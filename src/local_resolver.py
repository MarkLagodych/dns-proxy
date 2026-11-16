from dns.name import Name
import dns.name
from dns.zone import Zone
from dns.message import Message
from dns.rdataclass import RdataClass
from dns.rcode import Rcode
from dns.rdatatype import RdataType
from dns.rrset import RRset

from .dns_utils import make_response


_MAX_CNAME_HOPS = 8


class _ResponseDraft():
    def __init__(self, query: Message):
        self.query = query
        self.rcode = Rcode.NOERROR
        self.answer: list[RRset] = []
        self.authority: list[RRset] = []

    def build(self) -> bytes:
        return make_response(
            rcode=self.rcode,
            query=self.query,
            answered_local=True,
            answer=self.answer,
            authority=self.authority,
        )


class LocalResolver:
    def __init__(self):
        self.zones: dict[tuple[bytes, ...], Zone] = {}

    def add(self, zone: Zone):
        '''The zone's origin must not be None and must be canonicalized!'''

        assert zone.origin is not None, 'zone must have an origin'

        origin = zone.origin.relativize(dns.name.root)

        self.zones[origin.labels] = zone

    def resolve(self, query: Message) -> bytes | None:
        '''
        Resolves the query based on the loaded zone files or returns None
        if the queried domain is not covered by any of the zones.
        '''
        try:
            response_draft = self._resolve(query)

            if response_draft is None:
                return None

            return response_draft.build()
        except Exception:
            return None

    def find_zone(self, name: Name) -> Zone | None:
        '''
        Returns the zone that covers the given name, or None if no such zone
        exists.
        '''

        name = name.canonicalize().relativize(dns.name.root)

        for i in range(len(name)):
            zone = self.zones.get(name[i:])
            if zone is not None:
                return zone

        return None

    def _resolve(self, query: Message) -> _ResponseDraft | None:
        question = query.question[0]

        if question.rdclass != RdataClass.IN:
            return None

        zone = self.find_zone(question.name)
        if zone is None:
            return None

        name = question.name

        draft = _ResponseDraft(query)

        if question.rdtype not in (RdataType.CNAME, RdataType.ANY):
            zone, name = self._follow_cnames(
                draft, zone, name, question.rdtype
            )

        if zone is None:
            return draft  # CNAME chain followed outside local zones

        return draft

    def _follow_cnames(
        self, draft: _ResponseDraft, zone: Zone, name: Name, rdtype: RdataType
    ) -> tuple[Zone | None, Name]:
        '''
        Follows CNAMEs in the zone until a non-CNAME record is found or the
        maximum number of hops is reached. Adds all CNAMEs to the draft's
        answer section.
        '''
        for _hop in range(_MAX_CNAME_HOPS):
            data = self._get_record(zone, name, rdtype)
            if data is not None:
                return zone, name

            cname_data = self._get_record(zone, name, RdataType.CNAME)
            if cname_data is None:
                break

            name = self._get_cname_target(zone, cname_data)

            next_zone = self.find_zone(name)
            if next_zone is None:
                return next_zone, name  # No error!

            zone = next_zone

        draft.rcode = Rcode.NXDOMAIN
        return zone, name

    def _get_record(
        self, zone: Zone, name: Name, rdtype: RdataType
    ) -> RRset | None:
        assert zone.origin is not None
        local_name = name.canonicalize().relativize(zone.origin)

        return zone.get_rrset(local_name, rdtype)

    def _get_cname_target(self, zone: Zone, record: RRset) -> Name:
        local_name = record[0].target  # type: ignore

        assert zone.origin is not None
        return local_name.derelativize(zone.origin).canonicalize()
