from .logging import debug

from enum import Enum
from typing import Any, Callable, Coroutine

import asyncio
import socket
from sys import stderr


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        request_callback: Callable[
            [bytes, tuple[str, int]], Coroutine[Any, Any, None]
        ]
    ):
        self.request_callback = request_callback

    def datagram_received(self, data: bytes, addr):
        address: tuple[str, int] = (addr[0], addr[1])
        asyncio.create_task(self.request_callback(data, address))

    def error_received(self, exc: Exception) -> None:
        debug(f"UDP transport error received: {exc}")


async def start_udp_server(
    request_callback: Callable[
        [bytes, tuple[str, int]], Coroutine[Any, Any, None]
    ],
    host: str | None,
    port: int
) -> asyncio.DatagramTransport:
    '''
    Starts a UDP server.

    If `host` is None, the server will bind to all interfaces,
    both IPv4 and IPv6, with a single dual-stack socket.
    If dual-stack is not supported, raises OSError.
    '''

    kwargs = {}

    if host is None:
        kwargs['sock'] = _create_dualstack_wildcart_udp_socket(port)
    else:
        kwargs['local_addr'] = (host, port)

        if ':' in host:
            kwargs['family'] = socket.AF_INET6  # IPv6-only
        else:
            kwargs['family'] = socket.AF_INET  # IPv4-only

    loop = asyncio.get_running_loop()

    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UdpProtocol(request_callback),
        **kwargs
    )

    return transport


def _create_dualstack_wildcart_udp_socket(port: int) -> socket.socket:
    sock = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('::', port))
        return sock
    except OSError as e:
        if sock is not None:
            sock.close()

        raise OSError(
            f'Dual-stack IPv6 socket binding failed on port {port}: {e}'
        ) from e
