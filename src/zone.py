from .common_config import ConfigParseError


from dns.name import Name
from dns.zone import Zone


class _ZoneParser:
    def __init__(self, source: str, file_path: str = '<string>'):
        self.file_path = file_path
        self.lineno = 0
        self.source = source
        self.zone = Zone(None)
        self.ttl: int | None = None

    def parse(self) -> Zone:
        for lineno, line in enumerate(self.source.splitlines(), 1):
            self.lineno = lineno
            self._parse_line(line)

        if self.zone.origin is None:
            self._error('zone apex not defined')

        return self.zone

    def _error(self, message: str):
        raise ConfigParseError(self.file_path, self.lineno, message)

    def _parse_line(self, line: str):
        # TODO implement zone file parsing
        pass


class ZoneSet:
    def __init__(self):
        self.zones: dict[tuple[bytes, ...], Zone] = {}

    def add(self, zone: Zone):
        assert zone.origin is not None, 'zone must have an origin'
        self.zones[zone.origin.labels] = zone


def load_zone(file_path: str) -> Zone:
    '''Raises ConfigParseError if fails to read or parse the file.'''

    try:
        with open(file_path) as f:
            source = f.read()
    except Exception as e:
        raise ConfigParseError(file_path, 0, f'failed to read zone file: {e}')

    parser = _ZoneParser(source, file_path)
    return parser.parse()
