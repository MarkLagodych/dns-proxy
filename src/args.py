from argparse import ArgumentParser, ArgumentTypeError

from sys import argv
from ipaddress import ip_address
from urllib.parse import urlparse
from dataclasses import dataclass


@dataclass
class Args:
    # Upstream DNS server URL
    upstream: str

    # Upstream request timeout in whole seconds
    timeout: int

    # Allow insecure upstream connections
    insecure: bool

    # This DNS proxy port
    port: int

    # This DNS proxy address (IP v4/v6) or None for all local addresses
    address: str | None

    # Local zone file paths
    zone_files: list[str]

    # Blocklist file paths
    blocklist_files: list[str]


def integer_between(minimum: int, maximum: int):
    def parse(value):
        try:
            value = int(value)
        except ValueError as error:
            raise ArgumentTypeError('must be an integer') from error

        if not minimum <= value <= maximum:
            raise ArgumentTypeError(
                f'must be in [{minimum}..{maximum}]'
            )

        return value

    return parse


def url(value: str) -> str:
    parsed = urlparse(value)

    if parsed.scheme not in ('http', 'https'):
        raise ArgumentTypeError('must be an http(s) URL')

    return value


def address(value: str) -> str:
    if '%' in value:
        raise ArgumentTypeError('must not contain a zone index')

    try:
        return str(ip_address(value))
    except ValueError as error:
        raise ArgumentTypeError('must be an IP v4/v6 address') from error


def parse_args() -> Args:
    parser = ArgumentParser(
        prog='isa-dnsproxy', description='DNS Proxy',
    )

    parser.add_argument(
        '-u', '--upstream', help='HTTP(S) upstream resolver URL',
        required=True, type=url, action='append'
    )

    parser.add_argument(
        '-p', '--port', help='UDP or TCP port to listen on; default: 53',
        type=integer_between(1, 65535), action='append',
    )

    parser.add_argument(
        '-a', '--address',
        help='IP v4/v6 address to listen on; default: all local addresses',
        type=address, action='append'
    )

    parser.add_argument(
        '-z', '--zone', help='zone file; repeatable',
        action='append', default=[]
    )

    parser.add_argument(
        '-b', '--blocklist', help='blocklist file; repeatable',
        action='append', default=[]
    )

    parser.add_argument(
        '-w', '--timeout',
        help='upstream request timeout in whole seconds; default: 3',
        type=integer_between(1, 3600), action='append',
    )

    parser.add_argument(
        '--insecure', help='disable TLS certificate and hostname verification',
        action='append_const', const=True, default=[]
    )

    # Help should win over all other args (not handled by argparse)
    if '--help' in argv or '-h' in argv:
        parser.print_help()
        exit(0)

    args = parser.parse_args()

    for option in ('upstream', 'port', 'address', 'timeout'):
        values = getattr(args, option)
        if values is not None and len(values) > 1:
            parser.error(f'--{option} may only be specified once')

    args.upstream = args.upstream[0]
    args.port = (args.port or [53])[0]
    args.address = (args.address or [None])[0]
    args.timeout = (args.timeout or [3])[0]
    args.insecure = bool(args.insecure)

    return Args(
        upstream=args.upstream,
        port=args.port,
        address=args.address,
        zone_files=args.zone,
        blocklist_files=args.blocklist,
        timeout=args.timeout,
        insecure=args.insecure,
    )
