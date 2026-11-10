from .args import Args
from .blocklist import Blocklist
from .udp_server import start_udp_server
from .utils import ServerStartupError
from .logging import debug, log_listening_socket

import dns.asyncquery
import dns.message

import asyncio
import os


class DnsProxy():
    def __init__(self, args: Args, blocklist: Blocklist):
        self._args = args
        self._blocklist = blocklist
        self._stop_event = asyncio.Event()
        self._tcp_server: asyncio.Server | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None

        self._startup_task: asyncio.Task | None = None

        # Running tasks that serve TCP/UDP requests.
        self._tasks: set[asyncio.Task] = set()

        # Guards against multiple stop() calls.
        # The server can be stopped only once.
        self._is_stopping = False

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

            raise ServerStartupError(f"Failed to start server: {e}") from e

        except asyncio.CancelledError:
            if self._udp_transport is not None:
                self._udp_transport.close()

            if self._tcp_server is not None:
                self._tcp_server.close()
                await self._tcp_server.wait_closed()

            raise ServerStartupError("Server startup was cancelled")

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
        if self._is_stopping:
            # UDP transport is connectionless, so it cannot be explicitly
            # prevented from receiving new requests. Just ignore them.
            return

        self._register_current_task()

        try:
            pass  # TODO
        except asyncio.CancelledError:
            # TODO graceful shutdown, send SERVFAIL to the client
            pass
        except Exception as e:
            debug(f"Error handling UDP request from {address}: {e}")
        finally:
            self._unregister_current_task()

    async def _handle_tcp_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        peer = writer.get_extra_info('peername')

        self._register_current_task()

        try:
            pass  # TODO
        except asyncio.CancelledError:
            # TODO graceful shutdown, send SERVFAIL to the client
            pass
        except Exception as e:
            debug(f"Error handling TCP request from {peer}: {e}")
        finally:
            self._unregister_current_task()
            try:
                writer.close()
                await writer.wait_closed()
            except Exception as e:
                debug(f"Error closing TCP connection: {e}")

    async def _forward_query(
        self, query: dns.message.Message
    ) -> dns.message.Message:
        '''Raises dns.exception.Timeout if the query times out.'''

        return await dns.asyncquery.https(
            query,
            where=self._args.upstream,
            timeout=self._args.timeout,
            verify=self._get_dns_https_verification(),
        )

    def _get_dns_https_verification(self) -> bool | str:
        if self._args.insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use system trust store
