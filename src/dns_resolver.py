from .utils import Verdict
from logging import debug
from .blocklist import Blocklist
from .local_resolver import LocalResolver
from .dns_utils import \
    parse_query, make_response, replace_client_id, \
    validate_response, truncate_response, \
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

import asyncio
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
    ) -> bytes:
        '''
        Note: modifies the query during the processing!

        Raises:
        - DnsHttpsError if the HTTPS request fails or times out.
        - DnsTooManyUpstreamRequests if the concurrent requests exceed the cap.
        '''

        if self._current_requests >= self._request_cap:
            raise DnsTooManyUpstreamRequests()

        self._current_requests += 1
        try:
            response = await self.send_query(query)
        finally:
            self._current_requests -= 1

        return response

    async def send_query(
        self, query: dns.message.Message
    ) -> bytes:
        '''Raises dns.exception.Timeout if the query times out.'''

        async with httpx2.AsyncClient(
            verify=self._get_dns_https_verification(),
            trust_env=False,
        ) as client:
            # Use the original query bytes if possible
            response_bytes = query.wire

            if response_bytes is None:
                response_bytes = query.to_wire()

            upstream_query = replace_client_id(response_bytes, 0)

            try:
                response = await client.post(
                    self._url,
                    content=upstream_query,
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

            response_bytes = replace_client_id(response.content, query.id)

            return response_bytes

    def _get_dns_https_verification(self) -> bool | str:
        if self._insecure:
            return False  # Disable certificate verification

        ssl_cert_file = os.environ.get('SSL_CERT_FILE')
        if ssl_cert_file is not None:
            return ssl_cert_file

        return True  # Use the system trust store


class DnsResolver():
    def __init__(
        self, upstream: DnsUpstream, blocklist: Blocklist, local: LocalResolver
    ):
        self._upstream = upstream
        self._blocklist = blocklist
        self._local = local

    async def resolve_raw_query(
        self, data: bytes, truncate: bool = False
    ) -> tuple[Verdict, bytes | None]:

        try:
            query = parse_query(data)
        except (DnsTooShortError, DnsNotQuestionError) as e:
            debug(e)
            return Verdict.DROPPED, None
        except DnsNotNormalQueryError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.NOTIMP, raw_query=data,
            )
        except (DnsMultipleQuestionsError, DnsQuestionParseError) as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.FORMERR, raw_query=data,
            )
        except DnsOtherParseError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.FORMERR, raw_query=data, raw_question=e.question,
            )
        except DnsNotInternetClassError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.NOTIMP, query=e.message,
            )
        except DnsZoneTransferNotSupportedError as e:
            debug(e)
            return Verdict.INVALID, make_response(
                dns.rcode.REFUSED, query=e.message
            )

        return await self.resolve_query(query, truncate=truncate)

    async def resolve_query(
        self, query: dns.message.Message, truncate: bool = False
    ) -> tuple[Verdict, bytes | None]:

        local_answer = self._local.resolve(query)
        if local_answer is not None:
            local_bytes = local_answer.to_wire()

            if truncate:
                local_bytes = truncate_response(local_bytes, query)

            return Verdict.LOCAL, local_bytes

        if self._blocklist.is_blocked(query.question[0].name):
            return Verdict.BLOCKED, make_response(
                dns.rcode.NXDOMAIN, query=query,
            )

        try:
            response = await self._upstream.forward_query(query)

            err = validate_response(response, query)
            if err is not None:
                debug('Invalid response from upstream:', err)
                return Verdict.FORWARDED, make_response(
                    dns.rcode.SERVFAIL, query=query,
                )

            if truncate:
                response = truncate_response(response, query)

            return Verdict.FORWARDED, response
        except asyncio.CancelledError:
            debug('Upstream request was cancelled')
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query,
            )
        except DnsTooManyUpstreamRequests as e:
            debug('Too many upstream requests:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query,
            )
        except DnsHttpsError as e:
            debug('DNS upstream request failed:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query,
            )
        except Exception as e:
            debug('Unexpected error while forwarding query:', e)
            return Verdict.FORWARDED, make_response(
                dns.rcode.SERVFAIL, query=query,
            )
