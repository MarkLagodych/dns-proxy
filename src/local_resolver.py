from dns.name import Name
import dns.name
from dns.zone import Zone
from dns.message import Message
from dns.rdataclass import RdataClass
from dns.rcode import Rcode
from dns.rdatatype import RdataType
from dns.rrset import RRset
import dns.rrset
from dns.rdataset import Rdataset

from .dns_utils import make_response
from .logging import debug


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
        '''
        The zone's origin must not be None and must be canonicalized!

        If the zone's origin is already present in the resolver, raises
        ValueError.
        '''

        assert zone.origin is not None, 'zone must have an origin'

        origin = zone.origin.relativize(dns.name.root)

        if origin.labels in self.zones:
            raise ValueError(f'zone for {origin} already exists')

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
        except Exception as e:
            debug(f"Error resolving query", e)
            return None

    def find_zone(self, name: Name) -> Zone | None:
        '''
        Returns the zone that covers the given name, or None if no such zone
        exists.
        '''

        name = name.canonicalize().relativize(dns.name.root)

        # +1 makes sure we also check the root zone (empty labels) if it exists
        for i in range(len(name) + 1):
            zone = self.zones.get(name[i:])
            if zone is not None:
                return zone

        return None

    def exists(self, zone: Zone, name: Name) -> bool:
        '''
        Returns True if the given name owns a record or its ancestor owns
        a record.
        '''

        assert zone.origin is not None

        name = name.canonicalize()

        if not name.is_subdomain(zone.origin):
            return False

        local_name = name.relativize(zone.origin)

        if zone.get_node(local_name) is not None:
            return True

        for node_name in zone.nodes:
            if node_name.is_subdomain(local_name):
                return True

        return False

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
            zone, name = self._follow_cnames(draft, zone, name)

        if zone is None:
            return draft  # CNAME chain looped or escaped the zones, NOERROR

        found = False

        if question.rdtype == RdataType.ANY:
            records = self._get_all_records(zone, name)
            draft.answer.extend(records)

            if len(records) > 0:
                found = True

        else:
            record = self._get_record(zone, name, question.rdtype)
            if record is not None:
                draft.answer.append(record)
                found = True

        if not found:
            if not self.exists(zone, name):
                draft.rcode = Rcode.NXDOMAIN
            self._add_soa_authority(draft, zone)

        return draft

    def _follow_cnames(
        self, draft: _ResponseDraft, zone: Zone, name: Name
    ) -> tuple[Zone | None, Name]:
        '''
        Follows CNAMEs in the zone until a non-CNAME record is found or the
        maximum number of hops is reached. Adds all CNAMEs to the draft's
        answer section.
        '''

        visited = {name.canonicalize().derelativize(dns.name.root)}

        for _hop in range(_MAX_CNAME_HOPS):
            cname_record = self._get_record(zone, name, RdataType.CNAME)
            if cname_record is None:
                return zone, name

            draft.answer.append(cname_record)

            target = self._get_cname_target(zone, cname_record)
            if target in visited:
                return None, name  # CNAME loop detected, NOERROR

            visited.add(target)

            next_zone = self.find_zone(target)
            if next_zone is None:
                return None, name  # CNAME outside all zones, NOERROR

            zone = next_zone
            name = target

        return zone, name

    def _get_record(
        self, zone: Zone, name: Name, rdtype: RdataType
    ) -> RRset | None:
        assert zone.origin is not None

        local_name = name.canonicalize().relativize(zone.origin)
        record = zone.get_rrset(local_name, rdtype)

        if record is None:
            return None

        return self._make_absolute_rrset(zone, name.canonicalize(), record)

    def _get_all_records(
        self, zone: Zone, name: Name
    ) -> list[RRset]:
        assert zone.origin is not None
        local_name = name.canonicalize().relativize(zone.origin)

        node = zone.get_node(local_name)

        if node is None:
            return []

        return [
            self._make_absolute_rrset(zone, name, rdataset)
            for rdataset in node.rdatasets
        ]

    def _make_absolute_rrset(
        self, zone: Zone, name: Name, rdataset: Rdataset
    ) -> RRset:
        assert zone.origin is not None

        def make_absolute(rdata):
            fields = {
                field: getattr(rdata, field).derelativize(zone.origin)
                for field in ('target', 'exchange', 'mname', 'rname')
                if hasattr(rdata, field)
            }
            return rdata.replace(**fields) if fields else rdata

        return dns.rrset.from_rdata_list(
            name.canonicalize(),
            rdataset.ttl,
            [make_absolute(rdata) for rdata in rdataset],
        )

    def _get_cname_target(self, zone: Zone, record: RRset) -> Name:
        local_name = record[0].target  # type: ignore

        assert zone.origin is not None
        return local_name.derelativize(zone.origin).canonicalize()

    def _add_soa_authority(self, draft: _ResponseDraft, zone: Zone):
        '''Appends the zone SOA record to the authority section.'''

        assert zone.origin is not None
        soa = self._get_record(zone, zone.origin, RdataType.SOA)
        assert soa is not None, 'zone must have an SOA record'

        soa.ttl = min(soa.ttl, soa[0].minimum)  # type: ignore
        draft.authority.append(soa)
