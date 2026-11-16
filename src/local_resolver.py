from dns.name import Name
from dns.zone import Zone
from dns.message import Message
from dns.rdataclass import RdataClass


class LocalResolver:
    def __init__(self):
        self.zones: dict[tuple[bytes, ...], Zone] = {}

    def add(self, zone: Zone):
        assert zone.origin is not None, 'zone must have an origin'
        self.zones[zone.origin.labels] = zone

    def resolve(self, query: Message) -> Message | None:
        '''
        Resolves the query based on the loaded zone files or returns None
        if the queried domain is not covered by any of the zones.
        '''
        try:
            return self._resolve(query)
        except Exception:
            return None

    def _resolve(self, query: Message) -> Message | None:
        question = query.question[0]

        if question.rdclass != RdataClass.IN:
            return None

        # TODO
        raise NotImplementedError('resolve is not implemented yet')
