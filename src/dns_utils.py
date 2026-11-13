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


def get_op_code(flags: int) -> int:
    return (flags & (0b1111 << 11)) >> 11


def get_recursion_desired(flags: int) -> bool:
    return (flags & (0b1 << 8)) != 0


def get_checking_disabled(flags: int) -> bool:
    return (flags & (0b1 << 4)) != 0


def parse_question(src: bytes) -> dns.message.Message:
    '''Raises various exceptions that tell exactly what's wrong'''

    if len(src) < 12:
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
        parser = dns.wire.Parser(src, current=12)

        # From the dnspython source (dns.message._WireReader._get_question):
        question_name = parser.get_name(None, decompress=False)
        question_type, question_class = parser.get_struct('!HH')

        question = dns.rrset.RRset(
            question_name, question_class, question_type
        )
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
    answered_local: bool = False
) -> dns.message.Message:
    result = dns.message.Message()
    result.set_rcode(rcode)
    result.flags |= dns.flags.QR | dns.flags.RA

    if answered_local:
        result.flags |= dns.flags.AA

    if query is not None:
        result.id = query.id
        result.set_opcode(query.opcode())
        result.question = query.question

        if query.flags & dns.flags.RD:
            result.flags |= dns.flags.RD

        if query.flags & dns.flags.CD:
            result.flags |= dns.flags.CD
    else:
        assert raw_query is not None
        client_id = get_client_id(raw_query)
        flags = get_flags(raw_query)
        opcode = get_op_code(flags)
        recursion_desired = get_recursion_desired(flags)
        checking_disabled = get_checking_disabled(flags)

        result.id = client_id

        result.set_opcode(dns.opcode.Opcode(opcode))

        if recursion_desired:
            result.flags |= dns.flags.RD

        if checking_disabled:
            result.flags |= dns.flags.CD

        if raw_question is not None:
            result.question.append(raw_question)

    return result


def into_upstream(query: bytes) -> bytes:
    return bytes([0, 0]) + query[2:]


def from_upstream(response: bytes, client_id: int) -> bytes:
    return int.to_bytes(client_id, 2, 'big') + response[2:]


def validate_response(
    response: bytes, question: dns.message.Message
) -> str | None:
    '''Returns the error message or None.'''

    if not 12 <= len(response) <= 65535:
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
        parser = dns.wire.Parser(response, current=12)
        name = parser.get_name(None, decompress=False)
        qtype, qclass = parser.get_struct('!HH')
    except Exception as e:
        return f'failed to parse question of the response: {str(e)}'

    if name != question.question[0].name:
        return f'name mismatch: {name} != {question.question[0].name}'

    if qtype != question.question[0].rdtype:
        return f'type mismatch: {qtype} != {question.question[0].rdtype}'

    if qclass != question.question[0].rdclass:
        return f'class mismatch: {qclass} != {question.question[0].rdclass}'

    return None
