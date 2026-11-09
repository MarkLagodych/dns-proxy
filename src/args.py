import argparse

from .errors import EX_USAGE

from argparse import ArgumentParser, ArgumentTypeError

from sys import stderr
from ipaddress import ip_address
from urllib.parse import urlparse


class _ArgParser(ArgumentParser):
    def error(self, message):
        self.print_usage(stderr)
        self.exit(EX_USAGE, f"Error: {message}\n")


def integer_between(minimum: int, maximum: int):
    def parse(value):
        try:
            value = int(value)
        except ValueError as error:
            raise ArgumentTypeError("must be an integer") from error

        if not minimum <= value <= maximum:
            raise ArgumentTypeError(
                f"must be in [{minimum}..{maximum}]"
            )

        return value

    return parse


def url(value: str) -> str:
    parsed = urlparse(value)

    if parsed.scheme not in ("http", "https"):
        raise ArgumentTypeError("must be an http(s) URL")

    return value


def address(value: str) -> str:
    if "%" in value:
        raise ArgumentTypeError("must not contain a zone index")

    try:
        return str(ip_address(value))
    except ValueError as error:
        raise ArgumentTypeError(
            "must be a literal IPv4 or IPv6 address"
        ) from error


def parse_args():
    parser = _ArgParser(prog='isa-dnsproxy', description="ISA Project")

    parser.add_argument(
        "-u", "--upstream", required=True, type=url, action="append"
    )

    parser.add_argument(
        "-p",
        "--port",
        type=integer_between(1, 65535),
        action="append",
    )

    parser.add_argument("-a", "--address", type=address, action="append")

    parser.add_argument("-z", "--zone", action="append", default=[])

    parser.add_argument("-b", "--blocklist", action="append", default=[])

    parser.add_argument(
        "-w",
        "--timeout",
        type=integer_between(1, 3600),
        action="append",
    )

    parser.add_argument(
        "--insecure", action="append_const", const=True, default=[]
    )

    args = parser.parse_args()

    for option in ("upstream", "port", "address", "timeout"):
        values = getattr(args, option)
        if values is not None and len(values) > 1:
            parser.error(f"--{option} may only be specified once")

    args.upstream = args.upstream[0]
    args.port = (args.port or [53])[0]
    args.address = (args.address or [None])[0]
    args.timeout = (args.timeout or [3])[0]
    args.insecure = bool(args.insecure)
    return args
