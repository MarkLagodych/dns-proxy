'''
Task-specific DNS format validation utils.
'''


import dns.rdataclass
import dns.rdatatype
import dns.message
import dns.opcode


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
    def __init__(self, client_id: int):
        super().__init__('not a normal query')
        self.client_id = client_id


class DnsMultipleQuestionsError(DnsParseBaseError):
    def __init__(self, client_id: int):
        super().__init__('multiple questions')
        self.client_id = client_id


class DnsQuestionParseError(DnsParseBaseError):
    def __init__(self, client_id: int, parse_message: str):
        super().__init__(f'question parse error: {parse_message}')
        self.client_id = client_id


class DnsNotInternetClassError(DnsParseBaseError):
    def __init__(self, client_id: int, message: dns.message.Message):
        super().__init__('question is not of class INternet')
        self.client_id = client_id
        self.message = message


class DnsZoneTransferNotSupportedError(DnsParseBaseError):
    def __init__(self, client_id: int, message: dns.message.Message):
        super().__init__('DNS message is a zone transfer, unsupported')
        self.client_id = client_id
        self.message = message


def parse_question(src: bytes) -> dns.message.Message:
    '''Raises various exceptions that tell exactly what's wrong'''

    if len(src) < 12:
        raise DnsTooShortError()

    client_id = int.from_bytes(src[0:2], 'big')
    flags = int.from_bytes(src[2:4], 'big')
    question_count = int.from_bytes(src[4:6], 'big')

    is_response = (flags & (0b1 << 15)) != 0
    op_code = (flags & (0b1111 << 11)) >> 11

    if is_response:
        raise DnsNotQuestionError()

    if op_code != dns.opcode.QUERY:
        raise DnsNotNormalQueryError(client_id)

    if question_count != 1:
        raise DnsMultipleQuestionsError(client_id)

    try:
        msg = dns.message.from_wire(src)
    except Exception as e:
        raise DnsQuestionParseError(client_id, str(e)) from e

    if msg.question[0].rdclass != dns.rdataclass.IN:
        raise DnsNotInternetClassError(client_id, msg)

    if msg.question[0].rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR):
        raise DnsZoneTransferNotSupportedError(client_id, msg)

    return msg
