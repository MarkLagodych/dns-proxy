from .common_config import ConfigParseError

import dns.name
import dns.zone
from dns.name import Name
from dns.zone import Zone
from dns.rdatatype import RdataType

from ipaddress import IPv4Address, IPv6Address

from typing import Iterator


class _ZoneValidator:
    _MAX_UINT16 = 65535
    _MAX_INT32 = 2147483647
    _MAX_UINT32 = 4294967295

    def __init__(self, source: str, file_path: str = '<string>'):
        self.file_path = file_path
        self.lineno = 0
        self.source = source

        # The $ORIGIN value or the SOA owner
        self.origin: Name | None = None

        # The $TTL value
        self.ttl: int | None = None

        self.last_owner: Name | None = None

        self.record_ttls: dict[tuple[Name, RdataType], int] = {}

    def validate(self):
        for lineno, line in enumerate(self.source.splitlines(), 1):
            self.lineno = lineno

            try:
                self._validate_line(line)
            except ConfigParseError as e:
                e.message += f' (source: {line})'
                raise e
            except Exception as e:
                raise ConfigParseError(
                    self.file_path, lineno, f'{e} (source: {line})'
                ) from e

        self._validate_whole()

    def _error(self, message: str, e: Exception | None = None):
        if e is not None:
            raise ConfigParseError(
                self.file_path, self.lineno, message + ' ' + str(e)
            ) from e

        raise ConfigParseError(self.file_path, self.lineno, message)

    def _validate_whole(self):
        if self.origin is None:
            self._error('zone apex not defined')

    def _validate_line(self, line: str):
        line = line.split(';', maxsplit=1)[0]

        if len(line) == 0 or line.isspace():
            return

        if not line.isascii():
            self._error('line contains non-ASCII characters')

        if line.startswith('$'):
            self._validate_directive(line)
        else:
            self._validate_record(line)

    def _validate_directive(self, line: str):
        tokens = line.split()

        if len(tokens) != 2:
            self._error('directive must have exactly 2 tokens')

        directive = tokens[0]
        argument = tokens[1]

        if directive == '$ORIGIN':
            self._validate_origin_directive(argument)
        elif directive == '$TTL':
            self._validate_ttl_directive(argument)
        else:
            self._error(f'unsupported directive {tokens[0]}')

    def _validate_origin_directive(self, argument: str):
        '''argument cannot be empty'''

        if self.origin is not None:
            self._error('$ORIGIN may appear only once')

        if argument == '@':
            self._error('$ORIGIN cannot be @')

        try:
            self.origin = dns.name.from_text(argument, origin=None)
        except Exception as e:
            self._error(f'invalid $ORIGIN value {argument}', e)

        if not self.origin.is_absolute():
            self._error(f'$ORIGIN value {argument} must be absolute')

    def _validate_ttl_directive(self, argument: str):
        self.ttl = self._parse_ttl(argument)

    def _validate_record(self, line: str):
        '''line must not be empty'''

        repeats_owner = self._check_repeats_owner(line)

        tokens = self._tokenize(line)

        if repeats_owner:
            # Checked in _check_repeats_owner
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

        if token.upper() == 'IN':
            token = self._next_token(tokens)

        rdtype = self._parse_rdtype(token)

        self._validate_soa_owner(owner, rdtype)
        self._validate_duplicate_ttl(owner, rdtype, ttl)

        match rdtype:
            case RdataType.A:
                self._validate_a(tokens)
            case RdataType.AAAA:
                self._validate_aaaa(tokens)
            case RdataType.CNAME:
                self._validate_cname(tokens)
            case RdataType.NS:
                self._validate_ns(tokens)
            case RdataType.MX:
                self._validate_mx(tokens)
            case RdataType.SOA:
                self._validate_soa(tokens)
            case _:
                return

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

    def _validate_soa_owner(self, owner: Name, rdtype: RdataType):
        if self.origin is None:
            if rdtype != RdataType.SOA:
                self._error('first record must be SOA')

            if not owner.is_absolute():
                self._error('SOA record owner must be absolute')

            self.origin = owner.canonicalize()

    def _validate_duplicate_ttl(self, owner: Name, rdtype: RdataType, ttl: int):
        if (owner, rdtype) in self.record_ttls:
            prev_ttl = self.record_ttls[(owner, rdtype)]

            if prev_ttl != ttl:
                self._error(f'records of same owner&type with different TTL')

        self.record_ttls[(owner, rdtype)] = ttl

    def _parse_domain(self, token: str) -> Name:
        try:
            return dns.name.from_text(token, origin=self.origin)
        except Exception as e:
            self._error(f'invalid owner name {token}:', e)

    def _validate_domain(self, token: str):
        _ = self._parse_domain(token)

    def _parse_int(self, token: str, max_value: int) -> int:
        try:
            value = int(token)

            if not 0 <= value <= max_value:
                self._error(f'value {token} is out of range')

            return value

        except ValueError:
            self._error(f'invalid integer value {token}')

    def _validate_int(self, token: str, max_value: int):
        _ = self._parse_int(token, max_value)

    def _parse_ttl(self, token: str) -> int:
        return self._parse_int(token, self._MAX_UINT32)

    def _validate_ttl(self, token: str):
        _ = self._parse_ttl(token)

    def _validate_mx_preference(self, token: str):
        _ = self._parse_int(token, self._MAX_UINT16)

    def _validate_soa_counter(self, token: str):
        _ = self._parse_int(token, self._MAX_UINT32)

    def _parse_rdtype(self, token: str) -> RdataType:
        try:
            return RdataType.from_text(token)
        except Exception as e:
            self._error(f'invalid rdata type {token}:', e)

    def _validate_a(self, tokens: Iterator[str]):
        token = self._next_token(tokens)

        try:
            _ = IPv4Address(token)
        except Exception as e:
            self._error(f'invalid A record address {token}:', e)

    def _validate_aaaa(self, tokens: Iterator[str]):
        token = self._next_token(tokens)

        try:
            _ = IPv6Address(token)
        except Exception as e:
            self._error(f'invalid AAAA record address {token}:', e)

    def _validate_cname(self, tokens: Iterator[str]):
        self._validate_domain(self._next_token(tokens))

    def _validate_ns(self, tokens: Iterator[str]):
        self._validate_domain(self._next_token(tokens))

    def _validate_mx(self, tokens: Iterator[str]):
        # preference
        self._validate_mx_preference(self._next_token(tokens))

        # exchange
        self._validate_domain(self._next_token(tokens))

    def _validate_soa(self, tokens: Iterator[str]):
        # mname, rname
        self._validate_domain(self._next_token(tokens))
        self._validate_domain(self._next_token(tokens))

        # serial, refresh, retry, expire
        for _ in range(4):
            self._validate_soa_counter(self._next_token(tokens))

        # minimum
        self._validate_ttl(self._next_token(tokens))


def parse_zone(source: str, file_path: str = '<string>') -> Zone:
    '''Raises ConfigParseError if fails to parse the source.'''

    validator = _ZoneValidator(source, file_path)
    validator.validate()

    assert validator.origin is not None, 'origin must be set after validation'
    origin = validator.origin.canonicalize()

    try:
        zone = dns.zone.from_text(
            source,
            filename=file_path,
            origin=origin,
            check_origin=False  # Do not require an NS record
        )
    except Exception as e:
        raise ConfigParseError(
            file_path, 0, f'failed to parse zone file: {e}'
        ) from e

    return zone


def load_zone(file_path: str) -> Zone:
    '''Raises ConfigParseError if fails to read or parse the file.'''

    try:
        with open(file_path) as f:
            source = f.read()
    except Exception as e:
        raise ConfigParseError(file_path, 0, f'failed to read zone file: {e}')

    return parse_zone(source, file_path)
