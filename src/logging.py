from .utils import Verdict

import dns.rdatatype
import dns.rcode
import dns.name

import ipaddress
import os
import sys
from socket import socket
from datetime import datetime


_NO_VALUE = '-'

_ENABLE_DEBUG = os.environ.get('DEBUG_ISA_DNS_PROXY', '0') == '1'


def _format_timestamp(timestamp: datetime) -> str:
    return timestamp.astimezone().isoformat(timespec='seconds')


def _remove_zone_index(host: str) -> str:
    return host.split('%')[0]


def _format_client(host: str, port: int) -> str:
    address = ipaddress.ip_address(_remove_zone_index(host))

    if isinstance(address, ipaddress.IPv4Address):
        return f'{address}:{port}'

    if address.ipv4_mapped is not None:
        return f'{address.ipv4_mapped}:{port}'

    return f'[{address}]:{port}'


def _format_qname(name: dns.name.Name | None) -> str:
    if name is None:
        return _NO_VALUE

    return name.to_text()


def _format_qtype(qtype: dns.rdatatype.RdataType | None) -> str:
    if qtype is None:
        return _NO_VALUE

    try:
        return dns.rdatatype.to_text(qtype)
    except Exception:
        return f'TYPE{qtype}'


def _format_rcode(rcode: dns.rcode.Rcode | None) -> str:
    if rcode is None:
        return _NO_VALUE

    try:
        return dns.rcode.to_text(rcode)
    except Exception:
        return f'RCODE{rcode}'


def _format_verdict(verdict: Verdict) -> str:
    return verdict.value


def _format_log_line(
    timestamp: datetime,
    host: str,
    port: int,
    name: dns.name.Name | None,
    qtype: dns.rdatatype.RdataType | None,
    verdict: Verdict,
    rcode: dns.rcode.Rcode | None,
) -> str:
    return ' '.join([
        _format_timestamp(timestamp),
        _format_client(host, port),
        _format_qname(name),
        _format_qtype(qtype),
        _format_verdict(verdict),
        _format_rcode(rcode),
    ])


def log_query(
    host: str,
    port: int,
    name: dns.name.Name | None,
    qtype: dns.rdatatype.RdataType | None,
    verdict: Verdict,
    rcode: dns.rcode.Rcode | None,
):
    line = _format_log_line(
        datetime.now(), host, port, name, qtype, verdict, rcode
    )

    try:
        print(line, flush=True)
    except (OSError, ValueError):
        pass


def debug(s):
    if _ENABLE_DEBUG:
        print(f'DEBUG: {s}', file=sys.stderr, flush=True)


def error(s):
    try:
        print(f'ERROR: {s}', file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def log_listening_socket(socket: socket):
    name = socket.getsockname()

    addr = name[0]
    port = name[1]

    if ':' in addr:
        addr = f'[{addr}]'

    print(f'listening on {addr}:{port}', file=sys.stderr, flush=True)
