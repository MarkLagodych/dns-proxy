from .utils import Verdict
from .blocklist import Blocklist

from dns.message import Message, make_response, from_wire
import dns.rcode
import dns.asyncquery

import asyncio

import os


class DnsTooManyUpstreamRequests(Exception):
    def __init__(self):
        super().__init__('Too many DNS upstream requests')


class DnsUpstream():
    def __init__(
        self, url: str, timeout: float, insecure: bool, max_requests: int
    ):
        self._url = url
        self._timeout = timeout
        self._insecure = insecure
        self._request_cap = max_requests
        self._current_requests = 0

    async def forward_query(self, query: Message) -> Message:
        '''
        Note: modifies the query during the processing!

        Raises:
        - dns.exception.Timeout if the query times out.
        - DnsTooManyUpstreamRequests if the concurrent requests exceed the cap.
        '''

        if self._current_requests >= self._request_cap:
            raise DnsTooManyUpstreamRequests()

        id = query.id

        query.id = 0
        self._current_requests += 1
        try:
            response = await self.send_query(query)
        finally:
            query.id = id
            self._current_requests -= 1

        response.id = id

        return response

    async def send_query(self, query: Message) -> Message:
        '''Raises dns.exception.Timeout if the query times out.'''

        return await dns.asyncquery.https(
            query,
            where=self._url,
            timeout=self._timeout,
            verify=self._get_dns_https_verification(),
        )

    def _get_dns_https_verification(self) -> bool | str:
        if self._insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use system trust store


class DnsProcessor():
    def __init__(self, upstream: DnsUpstream, blocklist: Blocklist):
        self._upstream = upstream
        self._blocklist = blocklist

    async def process_raw_query(
        self, data: bytes
    ) -> tuple[Verdict, bytes | None]:

        query = from_wire(data)
        # TODO handle parsing errors
        if len(query.question) != 1:
            return Verdict.INVALID, self._formerr(query).to_wire()
        # TODO handle TooBig in .to_wire()

        verdict, response = await self.process_query(query)

        if response is not None:
            return verdict, response.to_wire()
        else:
            return verdict, None

    async def process_query(
        self, query: Message
    ) -> tuple[Verdict, Message | None]:
        if self._blocklist.is_blocked(query.question[0].name):
            return Verdict.BLOCKED, self._nonexistent(query)

        try:
            response = await self._upstream.forward_query(query)
            return Verdict.FORWARDED, response
        except DnsTooManyUpstreamRequests:
            return Verdict.FORWARDED, self._servfail(query)
        except asyncio.TimeoutError:
            return Verdict.FORWARDED, self._servfail(query)

    def _servfail(self, query: Message) -> Message:
        response = make_response(query)
        response.set_rcode(dns.rcode.SERVFAIL)
        return response

    def _formerr(self, query: Message) -> Message:
        response = make_response(query)
        response.set_rcode(dns.rcode.FORMERR)
        return response

    def _nonexistent(self, query: Message) -> Message:
        response = make_response(query)
        response.set_rcode(dns.rcode.NXDOMAIN)
        return response
