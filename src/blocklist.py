from .common_config import ConfigParseError

from dns.name import Name

import re
from typing import Iterable


_MAX_NAME_LEN = 253  # excluding the optional trailing dot
_MAX_LABELS = 127
_MAX_LABEL_LEN = 63

_WHITESPACE_CHARS = ' \t\r\n\f\v'
_WHITESPACE_RE = re.compile(r'[ \t\r\n\f\v]+')

# Labels in blocklists are strictly ASCII-only
_LABEL_RE = re.compile(r'[A-Za-z0-9_-]+')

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
    line = line.split('#')[0]
    line = line.strip(_WHITESPACE_CHARS)
    tokens = _WHITESPACE_RE.split(line)
    return list(filter(lambda s: len(s) > 0, tokens))


def _validate_domain_name(domain: str) -> str | None:
    '''Returns None on success, or an error message on failure'''

    if len(domain) == 0:
        return 'empty'

    if len(domain) > _MAX_NAME_LEN:
        return f'name too long, max allowed {_MAX_NAME_LEN}'

    labels = domain.split('.')

    if len(labels) > _MAX_LABELS:
        return f'too many domain labels, max allowed {_MAX_LABELS}'

    for label in labels:
        if len(label) == 0:
            return 'empty domain label'

        if len(label) > _MAX_LABEL_LEN:
            return f'domain label too long, max allowed {_MAX_LABEL_LEN}'

        if not _LABEL_RE.fullmatch(label):
            return 'domain label must consist of alphanums, `-`, and `_` only'

    return None


def _should_ignore_first_token(token: str) -> bool:
    # Ignore IPv6 (only as the first token!)
    return ':' in token


def _should_ignore_token(token: str) -> bool:
    # Ignore IPv4 addresses and host names
    return _NUMERIC_RE.fullmatch(token) is not None or token in _HOST_NAMES


def _strip_last_dot(domain: str) -> str:
    if domain.endswith('.'):
        return domain[:-1]

    return domain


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
    def load(file_path: str) -> 'Blocklist':
        try:
            with open(file_path) as f:
                return Blocklist.parse(f.read(), file_path)
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigParseError(file_path, 0, f'file read error: {e}')

    @staticmethod
    def parse(source: str, file: str = '<string>') -> 'Blocklist':
        blocklist = Blocklist()

        for lineno, line in enumerate(source.splitlines(), 1):
            blocklist._parse_line(file, lineno, line)

        return blocklist

    def add(self, domain: str):
        '''Forcibly adds a domain to the blocklist, bypassing validation.'''

        labels = tuple(domain.encode('ascii').lower().split(b'.'))
        self.entries.add(labels)

    def _parse_line(self, file: str, lineno: int, line: str):
        tokens = _split_tokens(line)

        if len(tokens) == 0:
            return

        if _should_ignore_first_token(tokens[0]):
            tokens = tokens[1:]

        for token in tokens:
            if _should_ignore_token(token):
                continue

            domain = _strip_last_dot(token)

            err = _validate_domain_name(domain)
            if err is not None:
                raise ConfigParseError(
                    file, lineno, f'invalid domain name {token}: {err}'
                )

            self.add(domain)

    def is_blocked(self, name: Name) -> bool:
        labels = tuple([label.lower() for label in name.labels])

        if len(labels) > 0 and len(labels[-1]) == 0:
            # The optional trailing dot produces an empty label, remove it
            labels = labels[:-1]

        for i in reversed(range(len(labels))):
            if labels[i:] in self.entries:
                return True

        return False
