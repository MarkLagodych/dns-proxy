from .common_config import ConfigParseError

import dns.name

import re
from typing import Iterable

# Domain names in blocklists are strictly ASCII-only
_DOMAIN_RE = re.compile(r'[A-Za-z0-9_\-\.]+')

# IPv4 addresses that must be ignored
_NUMERIC_RE = re.compile(r'[0-9.]+')

# hosts(5) header names that must be ignored
_HOST_NAMES = {
    'localhost',
    'localhost.localdomain',
    'local',
    'broadcasthost',
    'ip6-localhost',
    'ip6-loopback',
    'ip6-localnet',
    'ip6-mcastprefix',
    'ip6-allnodes',
    'ip6-allrouters',
    'ip6-allhosts',
}


def _split_tokens(line: str) -> list[str]:
    line = line.split('#', maxsplit=1)[0]
    return line.split()


class _ParseError(Exception):
    pass


def _parse_domain_name(domain: str) -> dns.name.Name:
    '''Returns a dns.name.Name on success, or raises _ParseError on failure'''

    if not _DOMAIN_RE.fullmatch(domain) or domain == '.':
        raise _ParseError('is empty or contains invalid characters')

    try:
        return dns.name.from_text(domain)
    except Exception as e:
        raise _ParseError(f'failed to parse: {e}')


def _should_ignore_first_token(token: str) -> bool:
    # Ignore IPv6 (only as the first token!)
    return ':' in token


def _should_ignore_token(token: str) -> bool:
    # Ignore IPv4 addresses and host names
    return (_NUMERIC_RE.fullmatch(token) is not None and token != '.') \
        or token in _HOST_NAMES


class Blocklist:
    def __init__(self, entries: Iterable[tuple[bytes, ...]] = ()):
        self.entries = set(entries)

    def union(self, other: 'Blocklist') -> 'Blocklist':
        return Blocklist(self.entries | other.entries)

    def __or__(self, other: 'Blocklist') -> 'Blocklist':
        return self.union(other)

    def update(self, other: 'Blocklist') -> None:
        self.entries |= other.entries

    def __ior__(self, other: 'Blocklist') -> 'Blocklist':
        self.update(other)
        return self

    @staticmethod
    def parse(source: str, file: str = '<string>') -> 'Blocklist':
        blocklist = Blocklist()

        for lineno, line in enumerate(source.splitlines(), 1):
            blocklist._parse_line(file, lineno, line)

        return blocklist

    def add(self, domain: dns.name.Name):
        domain = domain.canonicalize().relativize(dns.name.root)

        self.entries.add(domain.labels)

    def _parse_line(self, file: str, lineno: int, line: str):
        tokens = _split_tokens(line)

        if len(tokens) == 0:
            return

        if _should_ignore_first_token(tokens[0]):
            tokens = tokens[1:]

        for token in tokens:
            if _should_ignore_token(token):
                continue

            try:
                name = _parse_domain_name(token)
            except _ParseError as e:
                raise ConfigParseError(
                    file, lineno, f'invalid domain name {token}: {e}'
                )

            self.add(name)

    def is_blocked(self, name: dns.name.Name) -> bool:
        name = name.canonicalize().relativize(dns.name.root)

        for i in reversed(range(len(name))):
            if name[i:] in self.entries:
                return True

        return False


def load_blocklist(file_path: str) -> Blocklist:
    try:
        with open(file_path) as f:
            source = f.read()
    except Exception as e:
        raise ConfigParseError(file_path, 0, f'cannot read blocklist: {e}')

    return Blocklist.parse(source, file_path)
