"""
TLSA record types, RFC 2136 update builders, and the DNS client.
"""

from dataclasses import dataclass, field
from typing import Dict, List, NamedTuple, Optional

import dns.exception
import dns.flags
import dns.inet
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.resolver
import dns.tsig
import dns.update

from daneutils.tlsa import TLSAType


class TLSARecord(NamedTuple):
    """One TLSA record's RDATA"""
    usage: int
    selector: int
    mtype: int
    data: bytes

    @property
    def tlsatype(self) -> TLSAType:
        return TLSAType(self.usage, self.selector, self.mtype)

    def text(self) -> str:
        return "%d %d %d %s" % (self.usage, self.selector, self.mtype,
                                self.data.hex())

    def to_rdata(self) -> dns.rdata.Rdata:
        return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TLSA,
                                   self.text())

    @classmethod
    def from_rdata(cls, rdata) -> "TLSARecord":
        return cls(rdata.usage, rdata.selector, rdata.mtype, bytes(rdata.cert))


@dataclass
class RRsetView:
    """A TLSA RRset as read from DNS; ttl is None if it doesn't exist"""
    ttl: Optional[int]
    records: List[TLSARecord] = field(default_factory=list)

    @property
    def exists(self) -> bool:
        return self.ttl is not None


def format_rrset(owner: dns.name.Name, view: RRsetView) -> List[str]:
    if not view.exists:
        return ["%s: no TLSA records" % owner]
    return ["%s %d IN TLSA %s" % (owner, view.ttl, rec.text())
            for rec in view.records]


# dns.query.tcp raises EOFError when the peer closes the connection
_NET_ERRORS = (OSError, EOFError, dns.exception.DNSException)


class DNSError(Exception):
    """DNS operation failed"""


class UpdateRefused(DNSError):
    """The server refused an update; carries the rcode text"""

    def __init__(self, rcode_text: str):
        super().__init__("update refused: %s" % rcode_text)
        self.rcode_text = rcode_text


def _new_update(zone, key: Optional[dns.tsig.Key]) -> dns.update.UpdateMessage:
    msg = dns.update.UpdateMessage(zone)
    if key is not None:
        msg.use_tsig(key)
    return msg


def build_add(zone, owner, ttl: int, records: List[TLSARecord],
              key: Optional[dns.tsig.Key]) -> dns.update.UpdateMessage:
    msg = _new_update(zone, key)
    for rec in records:
        msg.add(owner, ttl, rec.to_rdata())
    return msg


def build_delete(zone, owner, records: List[TLSARecord], expected: RRsetView,
                 key: Optional[dns.tsig.Key]) -> dns.update.UpdateMessage:
    if not records:
        raise ValueError("no records to delete")
    if set(expected.records) <= set(records):
        raise ValueError("refusing to delete every record in the RRset")
    msg = _new_update(zone, key)
    rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.TLSA)
    for rec in expected.records:
        rdataset.add(rec.to_rdata())
    msg.present(owner, rdataset)
    for rec in records:
        msg.delete(owner, rec.to_rdata())
    return msg


class DNSClient:
    """What the runners need from DNS; tests substitute a fake"""

    # TSIG key used to sign updates built for this client
    key = None  # type: Optional[dns.tsig.Key]

    def get_tlsa(self, owner) -> RRsetView:
        raise NotImplementedError

    def send_update(self, msg) -> None:
        raise NotImplementedError

    def zone_ns(self, zone) -> Dict[dns.name.Name, List[str]]:
        raise NotImplementedError

    def tlsa_at(self, address: str, owner) -> Optional[RRsetView]:
        raise NotImplementedError


def _is_address(text: str) -> bool:
    for family in (dns.inet.AF_INET, dns.inet.AF_INET6):
        try:
            dns.inet.inet_pton(family, text)
            return True
        except (OSError, ValueError, dns.exception.DNSException):
            pass
    return False


def _view_from_response(resp: dns.message.Message, owner) -> RRsetView:
    rrset = resp.get_rrset(resp.answer, owner, dns.rdataclass.IN,
                           dns.rdatatype.TLSA)
    if rrset is None:
        return RRsetView(None, [])
    return RRsetView(rrset.ttl, [TLSARecord.from_rdata(r) for r in rrset])


class DnspythonClient(DNSClient):
    """DNSClient that talks to one server over TCP using dnspython"""

    def __init__(self, server: str, key: Optional[dns.tsig.Key],
                 timeout: float = 10.0):
        self.key = key
        self.timeout = timeout
        self.address = self._resolve_server(server)

    def _resolve_server(self, server: str) -> str:
        if _is_address(server):
            return server
        for rdtype in ("A", "AAAA"):
            try:
                answer = dns.resolver.resolve(server, rdtype)
                return answer[0].to_text()
            except dns.exception.DNSException:
                continue
        raise DNSError("cannot resolve server name %s" % server)

    def _query(self, address: str, qname, rdtype, require_aa=True):
        query = dns.message.make_query(qname, rdtype)
        query.flags &= ~dns.flags.RD
        resp = dns.query.tcp(query, address, timeout=self.timeout)
        if resp.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            raise DNSError("%s: %s" % (address, dns.rcode.to_text(resp.rcode())))
        if require_aa and not resp.flags & dns.flags.AA:
            raise DNSError("%s: response not authoritative" % address)
        return resp

    def get_tlsa(self, owner) -> RRsetView:
        try:
            resp = self._query(self.address, owner, dns.rdatatype.TLSA)
        except _NET_ERRORS as exc:
            raise DNSError("query %s TLSA failed: %s" % (owner, exc))
        return _view_from_response(resp, owner)

    def send_update(self, msg) -> None:
        try:
            resp = dns.query.tcp(msg, self.address, timeout=self.timeout)
        except _NET_ERRORS as exc:
            raise DNSError("update failed: %s" % exc)
        if resp.rcode() != dns.rcode.NOERROR:
            raise UpdateRefused(dns.rcode.to_text(resp.rcode()))

    def zone_ns(self, zone) -> Dict[dns.name.Name, List[str]]:
        try:
            resp = self._query(self.address, zone, dns.rdatatype.NS)
        except _NET_ERRORS as exc:
            raise DNSError("query %s NS failed: %s" % (zone, exc))
        rrset = resp.get_rrset(resp.answer, zone, dns.rdataclass.IN,
                               dns.rdatatype.NS)
        result = {}  # type: Dict[dns.name.Name, List[str]]
        if rrset is None:
            return result
        for rdata in rrset:
            addrs = []  # type: List[str]
            for rdtype in ("A", "AAAA"):
                try:
                    answer = dns.resolver.resolve(rdata.target, rdtype)
                except dns.exception.DNSException:
                    continue
                addrs.extend(r.to_text() for r in answer)
            result[rdata.target] = addrs
        return result

    def tlsa_at(self, address: str, owner) -> Optional[RRsetView]:
        try:
            resp = self._query(address, owner, dns.rdatatype.TLSA)
        except _NET_ERRORS + (DNSError,):
            return None
        return _view_from_response(resp, owner)
