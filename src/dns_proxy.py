from .args import Args
from .blocklist import Blocklist

import asyncio


class DnsProxy():
    def __init__(self, args: Args, blocklist: Blocklist):
        self.args = args
        self.blocklist = blocklist

    async def run(self):
        await asyncio.sleep(10)

    def stop(self):
        pass
