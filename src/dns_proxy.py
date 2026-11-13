from .args import Args
from .blocklist import Blocklist
from .udp_server import start_udp_server
from .logging import debug, log_listening_socket, log_answer
from .dns_resolver import DnsUpstream, DnsResolver
from .utils import Verdict

import asyncio


_MAX_UPSTREAM_REQUESTS = 70
_TCP_CONN_IDLE_TIMEOUT = 10.0  # seconds
_TCP_CONN_CLOSE_TIMEOUT = 0.5  # seconds


class ServerStartupError(Exception):
    '''
    Raised when the DNS proxy fails to start its server part,
    i.e. to create the TCP and UDP sockets.
    '''
    pass


class DnsProxy():
    def __init__(self, args: Args, blocklist: Blocklist):
        self._args = args
        self._blocklist = blocklist

        self._tcp_server: asyncio.Server | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None

        self._startup_task: asyncio.Task | None = None

        # Running tasks that serve TCP/UDP requests.
        self._tasks: set[asyncio.Task] = set()

        self._stop_event = asyncio.Event()

        # Guards against multiple stop() calls.
        # The server can be stopped only once.
        self._is_stopping = False

        self._upstream = DnsUpstream(
            url=args.upstream,
            timeout=args.timeout,
            insecure=args.insecure,
            max_requests=_MAX_UPSTREAM_REQUESTS,
        )

        self._processor = DnsResolver(
            blocklist=self._blocklist,
            upstream=self._upstream,
        )

    async def run(self):
        self._startup_task = asyncio.current_task()

        await self._startup()  # All exceptions are propagated

        self._log_listening()

        self._startup_task = None

        try:
            await self._stop_event.wait()
        finally:
            await self._shutdown()  # All exceptions are propagated

    async def _startup(self):
        try:
            self._udp_transport = await start_udp_server(
                self._handle_udp_request,
                host=self._args.address,
                port=self._args.port,
            )

            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_request,
                host=self._args.address,
                port=self._args.port,
            )

        except Exception as e:
            if self._udp_transport is not None:
                self._udp_transport.close()

            raise ServerStartupError(f'Failed to start server: {e}') from e

        except asyncio.CancelledError:
            if self._udp_transport is not None:
                self._udp_transport.close()

            if self._tcp_server is not None:
                self._tcp_server.close()
                await self._tcp_server.wait_closed()

            raise ServerStartupError('Server startup was cancelled')

    def _log_listening(self):
        assert self._tcp_server is not None
        assert self._udp_transport is not None

        for socket in self._tcp_server.sockets:
            log_listening_socket(socket)

        log_listening_socket(self._udp_transport.get_extra_info('socket'))

    async def _shutdown(self):
        assert self._tcp_server is not None
        assert self._udp_transport is not None

        await self._cancel_all_tasks()
        self._tcp_server.close()
        await self._tcp_server.wait_closed()
        self._udp_transport.close()

    def stop(self):
        if self._is_stopping:
            return

        self._is_stopping = True

        if self._startup_task is not None:
            self._startup_task.cancel()

        # Stop accepting new connections immediately.
        if self._tcp_server is not None:
            self._tcp_server.close()

        self._stop_event.set()

    async def _cancel_all_tasks(self):
        for task in self._tasks:
            task.cancel()

        await asyncio.gather(*self._tasks, return_exceptions=True)

    def _register_current_task(self):
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    def _unregister_current_task(self):
        task = asyncio.current_task()
        if task is not None:
            self._tasks.discard(task)

    async def _handle_udp_request(self, data: bytes, address: tuple[str, int]):
        assert self._udp_transport is not None

        if self._is_stopping:
            # _udp_transport is connectionless, so it cannot be explicitly
            # prevented from receiving new requests. Just ignore them.
            return

        self._register_current_task()

        try:
            verdict, answer = await self._processor.process_raw_query(data)

            if answer is not None:
                self._udp_transport.sendto(answer.to_wire(), address)

            log_answer(address, answer, verdict)

            # TODO DNS message truncation handling for UDP requests

        except asyncio.CancelledError:

            # TODO graceful shutdown, send SERVFAIL to the client
            debug('cancelled')
            pass

        except (BrokenPipeError, ConnectionResetError) as e:
            debug(f'UDP connection from {address} closed by client:', e)
        except Exception as e:
            debug(f'Error handling UDP request from {address}:', e)
        finally:
            self._unregister_current_task()

    async def _handle_tcp_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        peer = writer.get_extra_info('peername')
        address: tuple[str, int] = (peer[0], peer[1])

        self._register_current_task()

        try:
            while True:
                length_prefix = await asyncio.wait_for(
                    reader.readexactly(2), timeout=_TCP_CONN_IDLE_TIMEOUT
                )

                length = int.from_bytes(length_prefix, 'big')

                data = await asyncio.wait_for(
                    reader.readexactly(length), timeout=_TCP_CONN_IDLE_TIMEOUT
                )

                verdict, answer = await self._processor.process_raw_query(data)

                if answer is not None:
                    answer_bytes = answer.to_wire()
                    length_prefix = len(answer_bytes).to_bytes(2, 'big')
                    writer.write(length_prefix + answer_bytes)
                    await writer.drain()

                log_answer(address, answer, verdict)

                if verdict == Verdict.DROPPED:
                    # Close the connection after sending the response.
                    break

        except asyncio.CancelledError:

            # TODO graceful shutdown, send SERVFAIL to the client
            debug('cancelled')
            pass

        except (BrokenPipeError, ConnectionResetError) as e:
            debug(f'TCP connection closed by {address}:', e)
        except asyncio.IncompleteReadError as e:
            if len(e.partial) == 0:
                debug(f'TCP connection closed by {address}')
            else:
                debug(f'TCP connection closed mid-message by {address}:', e)
        except asyncio.TimeoutError as e:
            debug(f'TCP request from {address} timed out:', e)
        except Exception as e:
            debug(f'Error handling TCP request from {address}:', e)
        finally:
            self._unregister_current_task()
            try:
                writer.close()
                await asyncio.wait_for(
                    writer.wait_closed(), timeout=_TCP_CONN_CLOSE_TIMEOUT
                )
            except Exception as e:
                debug(f'Error closing TCP connection to {address}:', e)
