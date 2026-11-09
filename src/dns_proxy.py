from .args import Args
from .blocklist import Blocklist

import dns.asyncquery
import dns.message

import asyncio
import os


class DnsProxy():
    def __init__(self, args: Args, blocklist: Blocklist):
        self.args = args
        self.blocklist = blocklist
        self._stop_event = asyncio.Event()
        self._tcp_server: asyncio.Server | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None

    async def run(self):

        address = self.args.address
        if address is None:
            address = ''  # Bind to all interfaces

        loop = asyncio.get_running_loop()
        self._tcp_server = await asyncio.start_server(
            self._handle_tcp_request,
            host=address,
            port=self.args.port,
        )

        self._udp_transport, _ = await loop.create_datagram_endpoint(
            self._create_udp_protocol,
            local_addr=(address, self.args.port),
        )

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

    def _create_udp_protocol(self):
        proxy = self

        class UdpProtocol(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                asyncio.create_task(
                    proxy._handle_udp_request(data, addr)
                )

        return UdpProtocol()

    async def _handle_udp_request(self, data: bytes, address) -> None:
        pass

    async def _handle_tcp_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def _forward_query(
        self, query: dns.message.Message
    ) -> dns.message.Message:
        return await dns.asyncquery.https(
            query,
            where=self.args.upstream,
            verify=self._get_dns_https_verification(),
        )

    def _get_dns_https_verification(self) -> bool | str:
        if self.args.insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use system trust store
