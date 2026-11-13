from .utils import Verdict
from logging import debug
from .blocklist import Blocklist
from .dns_utils import parse_question, make_response, \
    DnsTooShortError, \
    DnsNotQuestionError, \
    DnsNotNormalQueryError, \
    DnsMultipleQuestionsError, \
    DnsNotInternetClassError, \
    DnsQuestionParseError, \
    DnsOtherParseError, \
    DnsZoneTransferNotSupportedError

import dns.message
import dns.rcode

import httpx2

import os


class DnsTooManyUpstreamRequests(Exception):
    def __init__(self):
        super().__init__('Too many DNS upstream requests')


class DnsHttpsError(Exception):
    def __init__(self, msg: str):
        super().__init__(f'DNS over HTTPS error: {msg}')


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
        - DnsHttpsError if the HTTPS request fails or times out.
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

        async with httpx2.AsyncClient(
            verify=self._get_dns_https_verification(),
            trust_env=False,
        ) as client:
            try:
                response = await client.post(
                    self._url,
                    content=query.to_wire(),
                    timeout=self._timeout,
                    follow_redirects=False,
                    headers={
                        'Content-Type': 'application/dns-message',
                        'Accept': 'application/dns-message'
                    },
                )
            except Exception as e:
                raise DnsHttpsError(str(e)) from e

            if not 200 <= response.status_code < 300:
                raise DnsHttpsError(
                    f'HTTP status code {response.status_code} from upstream'
                )

            # FIXME DO NOT (fully) PARSE UPSTREAM MESSAGES
            return dns.message.from_wire(response.content)

    def _get_dns_https_verification(self) -> bool | str:
        if self._insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use system trust store


class DnsResolver():
    def __init__(self, upstream: DnsUpstream, blocklist: Blocklist):
        self._upstream = upstream
        self._blocklist = blocklist

    async def process_raw_query(
        self, data: bytes
    ) -> tuple[Verdict, dns.message.Message | None]:

        try:
            query = parse_question(data)
        except (DnsTooShortError, DnsNotQuestionError) as e:
            debug(e)
            return Verdict.DROPPED, None
        except DnsNotNormalQueryError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.NOTIMP, raw_query=data
            )
        except (DnsMultipleQuestionsError, DnsQuestionParseError) as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.FORMERR, raw_query=data
            )
        except DnsOtherParseError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.SERVFAIL, raw_query=data, raw_question=e.question
            )
        except DnsNotInternetClassError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.NOTIMP, query=e.message
            )
        except DnsZoneTransferNotSupportedError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.REFUSED, query=e.message
            )

        return await self.process_query(query)

    async def process_query(
        self, query: dns.message.Message
    ) -> tuple[Verdict, dns.message.Message | None]:
        if self._blocklist.is_blocked(query.question[0].name):
            return Verdict.BLOCKED, make_response(
                dns.rcode.NXDOMAIN, query=query
            )

        try:
            response = await self._upstream.forward_query(query)
            return Verdict.FORWARDED, response
        except DnsTooManyUpstreamRequests as e:
            debug('Too many upstream requests:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query
            )
        except DnsHttpsError as e:
            debug('DNS upstream request failed:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query
            )
        except Exception as e:
            debug('Unexpected error while forwarding query:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query
            )
