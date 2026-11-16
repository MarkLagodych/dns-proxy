from .common_config import ConfigParseError

import dns.name
import dns.zone

from dns.rdataclass import IN
from dns.rdatatype import RdataType
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.ANY.CNAME import CNAME
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.NS import NS

from typing import Iterator


class _ZoneParser:
    _MAX_UINT16 = 65535
    _MAX_INT32 = 2147483647
    _MAX_UINT32 = 4294967295

    def __init__(self, source: str, file_path: str = '<string>'):
        self.file_path = file_path
        self.lineno = 0
        self.source = source

        # Zone's origin is the apex as per the assignment.
        # If None, then it's not set yet.
        self.zone = dns.zone.Zone(None)

        # The $TTL value
        self.ttl: int | None = None

        self.last_owner: dns.name.Name | None = None

    def parse(self) -> dns.zone.Zone:
        for lineno, line in enumerate(self.source.splitlines(), 1):
            self.lineno = lineno
            self._parse_line(line)

        self._validate()

        return self.zone

    def _error(self, message: str):
        raise ConfigParseError(self.file_path, self.lineno, message)

    def _validate(self):
        if self.zone.origin is None:
            self._error('zone apex not defined')

        # TODO validate records of same (owner, type) but different TTLs, etc.

    def _parse_line(self, line: str):
        line = line.split(';', maxsplit=1)[0]

        if len(line) == 0 or line.isspace():
            return

        if not line.isascii():
            self._error('line contains non-ASCII characters')

        if line.startswith('$'):
            self._parse_directive(line)
        else:
            self._parse_record(line)

    def _parse_directive(self, line: str):
        tokens = line.split()

        if len(tokens) != 2:
            self._error('directive must have exactly 2 tokens')

        directive = tokens[0]
        argument = tokens[1]

        if directive == '$ORIGIN':
            self._parse_origin_directive(argument)
        elif directive == '$TTL':
            self._parse_ttl_directive(argument)
        else:
            self._error(f'unsupported directive {tokens[0]}')

    def _parse_origin_directive(self, argument: str):
        '''argument cannot be empty'''

        if self.zone.origin is not None:
            self._error('$ORIGIN may appear only once')

        if argument == '@':
            self._error('$ORIGIN cannot be @')

        try:
            self.zone.origin = dns.name.from_text(argument)
        except Exception as e:
            self._error(f'invalid $ORIGIN value {argument}: {e}')

        if not self.zone.origin.is_absolute():
            self._error(f'$ORIGIN value {argument} must be absolute')

    def _parse_ttl_directive(self, argument: str):
        self.ttl = self._parse_ttl(argument)

    def _parse_record(self, line: str):
        '''line must not be empty'''

        repeats_owner = self._check_repeats_owner(line)

        tokens = self._tokenize(line)

        if repeats_owner:
            assert self.last_owner is not None
            owner = self.last_owner
        else:
            owner = self._parse_domain(self._next_token(tokens))
            self.last_owner = owner

        token = self._next_token(tokens)

        if token.isnumeric():
            ttl = self._parse_ttl(token)
            token = self._next_token(tokens)
        else:
            if self.ttl is None:
                self._error('TTL not specified and no $TTL directive defined')

            ttl = self.ttl

        if token == 'IN':
            token = self._next_token(tokens)

        rdtype = self._parse_rdtype(token)

        self._validate_soa_owner(rdtype, owner)

        match rdtype:
            case RdataType.A:
                rdata = A(IN, rdtype, self._next_token(tokens))
            case RdataType.AAAA:
                rdata = AAAA(IN, rdtype, self._next_token(tokens))
            case RdataType.CNAME:
                rdata = CNAME(IN, rdtype, self._parse_domain(
                    self._next_token(tokens)))
            case _:
                return  # TODO still store the record

    def _tokenize(self, line: str) -> Iterator[str]:
        return iter(line.split())

    def _next_token(self, tokens: Iterator[str]) -> str:
        try:
            return next(tokens)
        except StopIteration:
            self._error('unexpected end of line')

    def _check_repeats_owner(self, line: str) -> bool:
        repeats_owner = line[0].isspace()

        if repeats_owner and self.last_owner is None:
            self._error('record repeats owner but no previous owner defined')

        return repeats_owner

    def _parse_domain(self, token: str) -> dns.name.Name:
        try:
            return dns.name.from_text(token, origin=self.zone.origin)
        except Exception as e:
            self._error(f'invalid owner name {token}: {e}')

    def _parse_ttl(self, token: str) -> int:
        try:
            ttl = int(token)

            if not 0 <= ttl <= self._MAX_INT32:
                self._error(f'TTL value {token} is out of range')

            return ttl

        except ValueError:
            self._error(f'invalid TTL value {token}')

    def _parse_rdtype(self, token: str) -> RdataType:
        try:
            return RdataType.from_text(token)
        except Exception as e:
            self._error(f'invalid rdata type {token}: {e}')

    def _validate_soa_owner(self, rdtype: RdataType, owner: dns.name.Name):
        if self.zone.origin is None:
            if rdtype != RdataType.SOA:
                self._error('first record must be SOA')

            if not owner.is_absolute():
                self._error('SOA record owner must be absolute')


class ZoneSet:
    def __init__(self):
        self.zones: dict[dns.name.Name, dns.zone.Zone] = {}

    def add(self, zone: dns.zone.Zone):
        assert zone.origin is not None, 'zone must have an origin'
        self.zones[zone.origin] = zone

    # TODO


def load_zone(file_path: str) -> dns.zone.Zone:
    '''Raises ConfigParseError if fails to read or parse the file.'''

    try:
        with open(file_path) as f:
            source = f.read()
    except Exception as e:
        raise ConfigParseError(file_path, 0, f'failed to read zone file: {e}')

    parser = _ZoneParser(source, file_path)
    return parser.parse()
