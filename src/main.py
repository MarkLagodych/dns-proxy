from .args import parse_args, Args
from .blocklist import Blocklist, load_blocklist
from .zone import Zone, load_zone
from .local_resolver import LocalResolver
from .dns_proxy import DnsProxy, ServerStartupError
from .logging import error, debug

import asyncio
import signal

from os import EX_CONFIG, EX_UNAVAILABLE, EX_USAGE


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
            blocklist = load_blocklist(blocklist_file)
        except Exception as e:
            debug('failed to parse blocklist file', e)
            error(str(e))
            exit(EX_CONFIG)

        total |= blocklist

    return total


def read_zones(zone_files: list[str]) -> LocalResolver:
    local_resolver = LocalResolver()

    for zone_file in zone_files:
        try:
            zone = load_zone(zone_file)
            local_resolver.add(zone)
        except Exception as e:
            debug('failed to parse zone file', e)
            error(str(e))
            exit(EX_CONFIG)

    return local_resolver


def main():
    args = read_args()
    blocklist = read_blocklist(args.blocklist_files)
    local_resolver = read_zones(args.zone_files)

    proxy = DnsProxy(args, blocklist, local_resolver)

    try:
        asyncio.run(run_async(proxy))
    except ServerStartupError as e:
        error(f"Startup error: {e}")
        exit(EX_UNAVAILABLE)
    # Let unhandled exceptions crash the app with a full stack trace.
    # Python will exit(1) in that case


async def run_async(proxy: DnsProxy):
    loop = asyncio.get_running_loop()

    loop.add_signal_handler(signal.SIGINT, lambda: proxy.stop())
    loop.add_signal_handler(signal.SIGTERM, lambda: proxy.stop())
    loop.add_signal_handler(signal.SIGPIPE, lambda: debug('SIGPIPE received'))

    return await proxy.run()


if __name__ == '__main__':
    main()
