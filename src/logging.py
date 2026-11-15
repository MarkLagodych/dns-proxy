from .utils import Verdict
from .dns_utils import get_flags, get_response_code, get_question, \
    get_question_count

import dns.rdatatype
import dns.rcode
import dns.name
import dns.message

import ipaddress
import os
import sys
import traceback
from socket import socket
from datetime import datetime


_NO_VALUE = '-'

_ENABLE_DEBUG = os.environ.get('DEBUG_ISA_DNS_PROXY', '0') == '1'


def _log_stderr(s):
    try:
        print(s, file=sys.stderr, flush=True)
    except (BrokenPipeError, OSError, ValueError):
        pass


def _log_stdout(s):
    try:
        print(s, flush=True)
    except (BrokenPipeError, OSError, ValueError):
        pass


def debug(*args):
    if not _ENABLE_DEBUG:
        return

    strings = []

    for arg in args:
        if isinstance(arg, Exception):
            exception_info = ''.join(traceback.format_exception(arg))
            strings.append('\n' + exception_info + '\n\n\n=============\n\n\n')
        else:
            strings.append(str(arg))

    _log_stderr('DEBUG: ' + ' '.join(strings))


def error(s):
    _log_stderr(f'ERROR: {s}')


def log_upstream_cap(max_requests: int):
    _log_stderr(f'Max allowed concurrent upstream requests: {max_requests}')


def log_listening_socket(socket: socket):
    name = socket.getsockname()

    addr = name[0]
    port = name[1]

    if ':' in addr:
        addr = f'[{addr}]'

    _log_stderr(f'listening on {addr}:{port}')


def log_answer(
    address: tuple[str, int],
    answer: bytes | None,
    verdict: Verdict,
):
    qname = None
    qtype = None
    rcode = None

    if answer is not None:
        rcode = get_response_code(get_flags(answer))

        if get_question_count(answer) > 0:
            question = get_question(answer)
            qname = question.name
            qtype = question.rdtype

    _log_line(address, qname, qtype, verdict, rcode)


def _log_line(
    address: tuple[str, int],
    name: dns.name.Name | None,
    qtype: dns.rdatatype.RdataType | None,
    verdict: Verdict,
    rcode: dns.rcode.Rcode | None,
):
    _log_stdout(_format_line(address, name, qtype, verdict, rcode))


def _format_line(
    address: tuple[str, int],
    name: dns.name.Name | None,
    qtype: dns.rdatatype.RdataType | None,
    verdict: Verdict,
    rcode: dns.rcode.Rcode | None,
) -> str:
    return ' '.join([
        _format_timestamp(datetime.now()),
        _format_client(address),
        _format_qname(name),
        _format_qtype(qtype),
        _format_verdict(verdict),
        _format_rcode(rcode),
    ])


def _format_timestamp(timestamp: datetime) -> str:
    return timestamp.astimezone().isoformat(timespec='seconds')


def _remove_zone_index(host: str) -> str:
    return host.split('%')[0]


def _format_client(address: tuple[str, int]) -> str:
    host, port = address

    ip = ipaddress.ip_address(_remove_zone_index(host))

    if isinstance(ip, ipaddress.IPv4Address):
        return f'{ip}:{port}'

    if ip.ipv4_mapped is not None:
        return f'{ip.ipv4_mapped}:{port}'

    return f'[{ip}]:{port}'


def _format_qname(name: dns.name.Name | None) -> str:
    if name is None:
        return _NO_VALUE

    return name.to_text().lower()


def _format_qtype(qtype: dns.rdatatype.RdataType | None) -> str:
    if qtype is None:
        return _NO_VALUE

    return dns.rdatatype.to_text(qtype)


def _format_rcode(rcode: dns.rcode.Rcode | None) -> str:
    if rcode is None:
        return _NO_VALUE

    s = dns.rcode.to_text(rcode)

    if s.isnumeric():
        return f'RCODE{rcode}'  # Assignment-specific format

    return s


def _format_verdict(verdict: Verdict) -> str:
    return verdict.value
