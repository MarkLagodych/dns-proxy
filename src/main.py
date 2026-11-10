from .args import parse_args, Args
from .blocklist import Blocklist
from .dns_proxy import DnsProxy
from .utils import ServerStartupError
from .logging import error

import asyncio
import signal

from os import EX_CONFIG, EX_UNAVAILABLE, EX_USAGE
from sys import stderr


def read_args() -> Args:
    try:
        return parse_args()
    except SystemExit as e:
        # The argument parser prints the error message or help text by itself

        if e.code == 0:
            exit(0)
        else:
            exit(EX_USAGE)


def read_blocklist(blocklist_files: list[str]) -> Blocklist:
    total = Blocklist()
    for blocklist_file in blocklist_files:
        try:
            blocklist = Blocklist.load(blocklist_file)
        except Exception as e:
            error(str(e))
            exit(EX_CONFIG)

        total = total.union(blocklist)

    return total


# TODO read zone files


def main():
    args = read_args()
    blocklist = read_blocklist(args.blocklist_files)
    proxy = DnsProxy(args, blocklist)

    try:
        asyncio.run(run_async(proxy))
    except ServerStartupError as e:
        error(f"Startup error: {e}")
        exit(EX_UNAVAILABLE)
    # Let unhandled exceptions crash the app. Python will exit(1) in that case


async def run_async(proxy: DnsProxy):
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: proxy.stop())

    loop.add_signal_handler(signal.SIGPIPE, lambda: None)

    return await proxy.run()


if __name__ == '__main__':
    main()
