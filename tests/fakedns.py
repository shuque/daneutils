"""Fake DNS client for runner tests (test-only)."""

from typing import Callable, Dict, List, Optional, Union

import dns.name
import dns.rdataclass
import dns.rdatatype

from daneutils.dnsops import (DNSClient, DNSError, RRsetView, TLSARecord,
                              UpdateRefused)

PerAddress = Union[None, RRsetView, Callable[[int], Optional[RRsetView]]]


class FakeDNSClient(DNSClient):
    """Applies real UpdateMessage objects to an in-memory TLSA store."""

    def __init__(self, key=None) -> None:
        self.key = key
        self.zone_ns_error = None  # type: Optional[str]
        self.rrsets = {}  # type: Dict[dns.name.Name, RRsetView]
        self.sent = []  # type: List[object]
        self.ns = {}  # type: Dict[dns.name.Name, List[str]]
        self.per_address = {}  # type: Dict[str, PerAddress]
        self.attempts = {}  # type: Dict[str, int]
        self.tlsa_at_calls = []  # type: List[str]
        self.fail_next_update = None  # type: Optional[str]
        # raised by the next send_update instead of applying it
        self.update_error = None  # type: Optional[Exception]
        # get_tlsa raises DNSError(readback_error) once an update applied
        self.readback_error = None  # type: Optional[str]
        self.applied = 0
        self.drop_updates = False
        self.before_update = None  # type: Optional[Callable[[FakeDNSClient], None]]

    def get_tlsa(self, owner) -> RRsetView:
        if self.readback_error is not None and self.applied:
            raise DNSError(self.readback_error)
        view = self.rrsets.get(owner)
        if view is None:
            return RRsetView(None, [])
        return RRsetView(view.ttl, list(view.records))

    def zone_ns(self, zone) -> Dict[dns.name.Name, List[str]]:
        if self.zone_ns_error is not None:
            raise DNSError(self.zone_ns_error)
        return {name: list(addrs) for name, addrs in self.ns.items()}

    def tlsa_at(self, address: str, owner) -> Optional[RRsetView]:
        self.tlsa_at_calls.append(address)
        attempt = self.attempts.get(address, 0)
        self.attempts[address] = attempt + 1
        entry = self.per_address.get(address)
        if callable(entry):
            return entry(attempt)
        return entry

    @staticmethod
    def _records(rrset) -> List[TLSARecord]:
        return [TLSARecord.from_rdata(r) for r in rrset]

    def _check_prerequisites(self, msg) -> None:
        wanted = {}  # type: Dict[tuple, List[TLSARecord]]
        for rrset in msg.prerequisite:
            key = (rrset.name, rrset.rdtype)
            if rrset.rdclass == dns.rdataclass.ANY:
                if not self.get_tlsa(rrset.name).exists:
                    raise UpdateRefused("NXRRSET")
                continue
            wanted.setdefault(key, []).extend(self._records(rrset))
        for (name, _rdtype), records in wanted.items():
            current = self.get_tlsa(name)
            if set(current.records) != set(records):
                raise UpdateRefused("NXRRSET")

    def _apply_updates(self, msg) -> None:
        for rrset in msg.update:
            name = rrset.name
            if rrset.rdtype != dns.rdatatype.TLSA:
                continue
            if rrset.deleting == dns.rdataclass.ANY:
                self.rrsets.pop(name, None)
            elif rrset.deleting == dns.rdataclass.NONE:
                view = self.rrsets.get(name)
                if view is None:
                    continue
                gone = set(self._records(rrset))
                view.records = [r for r in view.records if r not in gone]
                if not view.records:
                    del self.rrsets[name]
            else:
                view = self.rrsets.get(name)
                if view is None:
                    view = RRsetView(rrset.ttl, [])
                    self.rrsets[name] = view
                for rec in self._records(rrset):
                    if rec not in view.records:
                        view.records.append(rec)

    def send_update(self, msg) -> None:
        self.sent.append(msg)
        if self.before_update is not None:
            self.before_update(self)
        if self.fail_next_update is not None:
            text, self.fail_next_update = self.fail_next_update, None
            raise UpdateRefused(text)
        if self.update_error is not None:
            exc, self.update_error = self.update_error, None
            raise exc
        self._check_prerequisites(msg)
        if not self.drop_updates:
            self._apply_updates(msg)
        self.applied += 1
