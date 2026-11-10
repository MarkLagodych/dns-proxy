from .args import parse_args, Args
from .blocklist import Blocklist
from .dns_proxy import DnsProxy

import asyncio
import signal

from os import EX_CONFIG, EX_USAGE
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
            print(str(e), file=stderr)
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
    except Exception as e:
        print(f"Error: {e}", file=stderr)
        exit(0)


async def run_async(proxy: DnsProxy):
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, proxy.stop)

    loop.add_signal_handler(signal.SIGPIPE, lambda: None)

    return await proxy.run()


if __name__ == '__main__':
    main()
