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

    async def run(self):
        try:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_request,
                host=self._args.address,
                port=self._args.port,
            )

            self._udp_transport = await start_udp_server(
                self._handle_udp_request,
                host=self._args.address,
                port=self._args.port,
            )
        except Exception as e:
            if self._tcp_server is not None:
                self._tcp_server.close()

            raise ServerStartupError(f"Failed to start server: {e}") from e

        for socket in self._tcp_server.sockets:
            log_listening_socket(socket)

        log_listening_socket(self._udp_transport.get_extra_info('socket'))

        try:
            await self._stop_event.wait()
        finally:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._udp_transport.close()
            self._tcp_server = None
            self._udp_transport = None

    def stop(self):
        self._stop_event.set()

        # TODO finish all active communications before stopping the server

    async def _handle_udp_request(self, data: bytes, address: tuple[str, int]):
        pass

    async def _handle_tcp_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        try:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception as e:
                debug(f"Error closing TCP connection: {e}")

    async def _forward_query(
        self, query: dns.message.Message
    ) -> dns.message.Message:
        return await dns.asyncquery.https(
            query,
            where=self._args.upstream,
            verify=self._get_dns_https_verification(),
        )

    def _get_dns_https_verification(self) -> bool | str:
        if self._args.insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use system trust store
