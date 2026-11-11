from .utils import Verdict

import dns.message
import dns.rcode
import dns.asyncquery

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

    async def forward_query(
        self, query: dns.message.Message
    ) -> dns.message.Message:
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

    async def send_query(
        self, query: dns.message.Message
    ) -> dns.message.Message:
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


def make_servfail_message(query: dns.message.Message) -> dns.message.Message:
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.SERVFAIL)
    return response
