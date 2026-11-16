'''
Task-specific DNS format parsing and validation utils.
'''

import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.wire


_MIN_DNS_MESSAGE_SIZE = 12
_MAX_DNS_MESAGE_SIZE = 65535
_MIN_TRUNCATION_SIZE = 512
_MAX_TRUNCATION_SIZE = 1232
_ACCEPTED_PAYLOAD_SIZE = _MAX_TRUNCATION_SIZE


def _clamp(x: int, min_value: int, max_value: int) -> int:
    return max(min(x, max_value), min_value)


class DnsParseBaseError(Exception):
    def __init__(self, msg: str):
        super().__init__(f'DNS message parse error: {msg}')


class DnsTooShortError(DnsParseBaseError):
    def __init__(self):
        super().__init__('shorter than 12 octets')


class DnsNotQuestionError(DnsParseBaseError):
    def __init__(self):
        super().__init__('not a question')


class DnsNotNormalQueryError(DnsParseBaseError):
    def __init__(self):
        super().__init__('not a normal query')


class DnsMultipleQuestionsError(DnsParseBaseError):
    def __init__(self):
        super().__init__('multiple questions')


class DnsQuestionParseError(DnsParseBaseError):
    def __init__(self, parse_message: str):
        super().__init__(f'question parse error: {parse_message}')


class DnsOtherParseError(DnsParseBaseError):
    def __init__(
        self,
        question: dns.rrset.RRset,
        parse_message: str
    ):
        super().__init__(f'question parse error: {parse_message}')
        self.question = question


class DnsNotInternetClassError(DnsParseBaseError):
    def __init__(self, message: dns.message.Message):
        super().__init__('question is not of class INternet')
        self.message = message


class DnsZoneTransferNotSupportedError(DnsParseBaseError):
    def __init__(self, message: dns.message.Message):
        super().__init__('DNS message is a zone transfer, unsupported')
        self.message = message


def get_client_id(src: bytes) -> int:
    '''src must have sufficient length'''
    return int.from_bytes(src[0:2], 'big')


def get_flags(src: bytes) -> int:
    '''src must have sufficient length'''
    return int.from_bytes(src[2:4], 'big')


def get_question_count(src: bytes) -> int:
    '''src must have sufficient length'''
    return int.from_bytes(src[4:6], 'big')


def get_is_response(flags: int) -> bool:
    return (flags & (0b1 << 15)) != 0


def get_op_code(flags: int) -> dns.opcode.Opcode:
    return dns.opcode.Opcode((flags & (0b1111 << 11)) >> 11)


def get_recursion_desired(flags: int) -> bool:
    return (flags & (0b1 << 8)) != 0


def get_checking_disabled(flags: int) -> bool:
    return (flags & (0b1 << 4)) != 0


def get_response_code(flags: int) -> dns.rcode.Rcode:
    return dns.rcode.Rcode(flags & 0b1111)


def get_question(src: bytes) -> dns.rrset.RRset:
    # From the dnspython source (dns.message._WireReader._get_question):
    parser = dns.wire.Parser(src, current=12)
    name = parser.get_name(None, decompress=False)
    qtype, qclass = parser.get_struct('!HH')
    return dns.rrset.RRset(name, qclass, qtype)


def parse_query(src: bytes) -> dns.message.Message:
    '''Raises various exceptions that tell exactly what's wrong'''

    if len(src) < _MIN_DNS_MESSAGE_SIZE:
        raise DnsTooShortError()

    flags = get_flags(src)
    question_count = get_question_count(src)
    is_response = get_is_response(flags)
    op_code = get_op_code(flags)

    if is_response:
        raise DnsNotQuestionError()

    if op_code != dns.opcode.QUERY:
        raise DnsNotNormalQueryError()

    if question_count != 1:
        raise DnsMultipleQuestionsError()

    try:
        question = get_question(src)
    except Exception as e:
        raise DnsQuestionParseError(str(e)) from e

    try:
        msg = dns.message.from_wire(src)
    except Exception as e:
        raise DnsOtherParseError(question, str(e)) from e

    if msg.question[0].rdclass != dns.rdataclass.IN:
        raise DnsNotInternetClassError(msg)

    if msg.question[0].rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR):
        raise DnsZoneTransferNotSupportedError(msg)

    return msg


def make_response(
    rcode: dns.rcode.Rcode,
    query: dns.message.Message | None = None,
    raw_query: bytes | None = None,
    raw_question: dns.rrset.RRset | None = None,
    answered_local: bool = False,
    answer: list[dns.rrset.RRset] | None = None,
    authority: list[dns.rrset.RRset] | None = None,
) -> bytes:
    '''
    Call variants:

    ```
    # Parsing failed early
    make_response(rcode, raw_query=a)

    # Parsing failed, but the question was parsed
    make_response(rcode, raw_query=a, raw_question=b)

    # Parsing succeeded
    make_response(rcode, query=a)

    # Local answer
    make_response(rcode, query=a, answered_local=True, answer=b, authority=c)
    ```

    `answered_local` must be given only if the verdict is LOCAL
    (which means the proxy answered by using a local zone file,
    so that the response is authoritative).

    `answer` and `authority` must be given if `answered_local` is True.

    `truncate` must be given in case of DNS over UDP.
    '''

    result = dns.message.Message(0)
    result.set_rcode(rcode)
    result.flags |= dns.flags.QR | dns.flags.RA

    if answered_local:
        result.flags |= dns.flags.AA

        if answer is not None:
            result.answer = answer

        if authority is not None:
            result.authority = authority

    if query is not None:
        result.id = query.id
        result.set_opcode(query.opcode())
        result.question = query.question

        if query.flags & dns.flags.RD:
            result.flags |= dns.flags.RD

        if query.flags & dns.flags.CD:
            result.flags |= dns.flags.CD

        if query.edns >= 0:
            result.use_edns(payload=_ACCEPTED_PAYLOAD_SIZE)
    else:
        assert raw_query is not None
        client_id = get_client_id(raw_query)
        flags = get_flags(raw_query)
        opcode = get_op_code(flags)
        recursion_desired = get_recursion_desired(flags)
        checking_disabled = get_checking_disabled(flags)

        result.id = client_id

        result.set_opcode(opcode)

        if recursion_desired:
            result.flags |= dns.flags.RD

        if checking_disabled:
            result.flags |= dns.flags.CD

        if raw_question is not None:
            result.question.append(raw_question)

    # Do not truncate here
    return result.to_wire(max_size=_MAX_DNS_MESAGE_SIZE)


def replace_client_id(message: bytes, client_id: int) -> bytes:
    '''Returns a copy of the message with the client ID replaced.'''
    return int.to_bytes(client_id, 2, 'big') + message[2:]


def validate_response(
    response: bytes, query: dns.message.Message
) -> str | None:
    '''Returns the error message or None.'''

    if not _MIN_DNS_MESSAGE_SIZE <= len(response) <= _MAX_DNS_MESAGE_SIZE:
        return f'wrong size: {len(response)}'

    flags = get_flags(response)
    is_response = get_is_response(flags)
    op_code = get_op_code(flags)
    question_count = get_question_count(response)

    if not is_response:
        return f'not a response: {is_response}'

    if op_code != dns.opcode.QUERY:
        return f'wrong opcode: {op_code}'

    if question_count != 1:
        return f'wrong question count: {question_count}'

    try:
        question = get_question(response)
    except Exception as e:
        return f'failed to parse question of the response: {str(e)}'

    if question != query.question[0]:
        return f'question mismatch: {question} != {query.question[0]}'

    return None


def truncate_response(response: bytes, query: dns.message.Message) -> bytes:
    max_size = _MIN_TRUNCATION_SIZE

    if query.edns >= 0:
        max_size = _clamp(
            query.payload, _MIN_TRUNCATION_SIZE, _MAX_TRUNCATION_SIZE,
        )

    if len(response) <= max_size:
        return response

    msg = dns.message.Message(query.id)
    msg.set_opcode(query.opcode())
    msg.flags = get_flags(response) | dns.flags.TC
    msg.question = query.question

    if query.edns >= 0:
        msg.use_edns(payload=_ACCEPTED_PAYLOAD_SIZE)

    return msg.to_wire()
