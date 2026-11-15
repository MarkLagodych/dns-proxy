from .common_config import ConfigParseError

from ipaddress import IPv4Address, IPv6Address

import dns.name
from dns.name import Name
from dns.zone import Zone

from dns.rdata import Rdata
from dns.rdataclass import IN
from dns.rdatatype import RdataType, is_metatype
from dns.rdtypes.ANY.CNAME import CNAME
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.NS import NS
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA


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
        self.zone = Zone(None)

        # The $TTL value
        self.ttl: int | None = None

        self.last_owner: Name | None = None

    def parse(self) -> Zone:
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

    def _parse_line(self, line: str) -> None:
        line = line.split(';', maxsplit=1)[0]

        if line.startswith('$'):
            self._parse_directive(line)
        else:
            self._parse_record(line)

    def _parse_directive(self, line: str) -> None:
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

    def _parse_origin_directive(self, argument: str) -> None:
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

    def _parse_ttl_directive(self, argument: str) -> None:
        try:
            self.ttl = int(argument)

            if not 0 <= self.ttl <= self._MAX_INT32:
                self._error(f'TTL value {argument} is out of range')
        except ValueError:
            self._error(f'invalid TTL value {argument}')

    def _parse_record(self, line: str) -> None:
        repeats_owner = line[0].isspace()

        tokens = line.split()

        if len(tokens) != 3 or (repeats_owner and len(tokens) < 3):
            self._error('record must have at least 3 fields')

        # TODO


class ZoneSet:
    def __init__(self):
        self.zones: dict[tuple[bytes, ...], Zone] = {}

    def add(self, zone: Zone):
        assert zone.origin is not None, 'zone must have an origin'
        self.zones[zone.origin.labels] = zone

    # TODO


def load_zone(file_path: str) -> Zone:
    '''Raises ConfigParseError if fails to read or parse the file.'''

    try:
        with open(file_path) as f:
            source = f.read()
    except Exception as e:
        raise ConfigParseError(file_path, 0, f'failed to read zone file: {e}')

    parser = _ZoneParser(source, file_path)
    return parser.parse()
