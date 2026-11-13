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

from dns.message import Message
import dns.rcode
import dns.asyncquery
from dns.query import HTTPVersion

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
            # Force text-based HTTP/1.1 for ease of testing and debugging
            http_version=HTTPVersion.HTTP_1
        )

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
    ) -> tuple[Verdict, Message | None]:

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
        self, query: Message
    ) -> tuple[Verdict, Message | None]:
        if self._blocklist.is_blocked(query.question[0].name):
            return Verdict.BLOCKED, make_response(
                dns.rcode.REFUSED, query=query
            )

        try:
            response = await self._upstream.forward_query(query)
            return Verdict.FORWARDED, response
        except DnsTooManyUpstreamRequests:
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query
            )
        except asyncio.TimeoutError:
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query
            )
