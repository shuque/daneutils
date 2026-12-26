"""Keep/delete rules and safeguards for cleanup (pure: no network).

Decides which TLSA records may be deleted and when the run must be refused.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import List

from cryptography import x509

from daneutils.certs import (CertFile, cert_der, issued_by, newest,
                             not_after, not_before)
from daneutils.dnsops import RRsetView, TLSARecord
from daneutils.tlsa import TLSAType, association_data


class Action(Enum):
    KEEP_SERVED = "keep (matches served certificate)"
    KEEP_NEWEST = "keep (matches newest certificate)"
    KEEP_INDATE = "keep (matches certificate still in date)"
    KEEP_UNCHECKED = "keep (issuer signature could not be checked)"
    DELETE_EXPIRED = "delete (matches only expired certificates)"
    UNMATCHED = "matches no known certificate"
    UNLISTED = "type not managed"


@dataclass
class Verdict:
    record: TLSARecord
    action: Action
    matches_served: bool = False
    matches_newest: bool = False
    delete: bool = False
    note: str = ""


@dataclass
class CleanupPlan:
    verdicts: List[Verdict] = field(default_factory=list)
    deletions: List[TLSARecord] = field(default_factory=list)
    refusals: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def refused(self) -> bool:
        return bool(self.refusals)

    @property
    def has_news(self) -> bool:
        return bool(self.deletions or self.warnings or self.refusals)


def _subject(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string()


def safeguard_refusals(verdicts: List[Verdict], params: List[TLSAType],
                       max_deletions: int) -> List[str]:
    """Refusal messages for a plan; verdicts carry the planned deletions."""
    refusals = []
    ptext = ", ".join(str(p) for p in params)
    listed = [v for v in verdicts if v.action is not Action.UNLISTED]
    if not any(v.matches_served for v in listed):
        refusals.append("served certificate matches no published %s record: "
                        "possible DANE outage" % ptext)
        return refusals
    remaining = [v for v in verdicts if not v.delete]
    remaining_listed = [v for v in remaining
                        if v.action is not Action.UNLISTED]
    if not any(v.matches_served for v in remaining_listed):
        refusals.append("planned deletions would remove every record "
                        "matching the served certificate")
    if (any(v.matches_newest for v in listed)
            and not any(v.matches_newest for v in remaining_listed)):
        refusals.append("planned deletions would remove every record "
                        "matching the newest certificate")
    if verdicts and not remaining:
        refusals.append("planned deletions would remove every record "
                        "in the RRset")
    count = sum(1 for v in verdicts if v.delete)
    if count > max_deletions:
        refusals.append("%d deletions planned, more than the limit of %d: "
                        "nothing deleted (raise it with --max-deletions N)"
                        % (count, max_deletions))
    return refusals


def plan_cleanup(rrset: RRsetView, params: List[TLSAType],
                 ee_certs: List[CertFile], ca_certs: List[x509.Certificate],
                 served: x509.Certificate, now: datetime, max_deletions: int,
                 delete_unmatched: bool = False,
                 delete_unlisted: bool = False,
                 stale_after_hours: int = 24,
                 expiry_warn_days: int = 14) -> CleanupPlan:
    plan = CleanupPlan()
    newest_file = newest(ee_certs)
    newest_cert = newest_file.cert
    ee_all = [c.cert for c in ee_certs]
    if all(cert_der(served) != cert_der(c) for c in ee_all):
        ee_all.append(served)
    unverifiable = []  # subjects of CAs whose signature couldn't be checked

    def check_issuer(leaf, cas, unchecked) -> bool:
        """True if any CA in cas verifiably issued leaf.

        Checks every CA (no short-circuit), so that each one whose
        signature can't be checked is warned about and noted.
        """
        found = False
        for ca in cas:
            res = issued_by(leaf, ca)
            if res is None:
                name = _subject(ca)
                if name not in unverifiable:
                    unverifiable.append(name)
                if name not in unchecked:
                    unchecked.append(name)
            elif res:
                found = True
        return found

    for rec in rrset.records:
        t = rec.tlsatype
        if t not in params:
            plan.verdicts.append(Verdict(rec, Action.UNLISTED,
                                         delete=delete_unlisted))
            continue
        unchecked = []  # type: List[str]
        if t.usage in (1, 3):
            matching = [c for c in ee_all
                        if association_data(c, t.selector, t.mtype)
                        == rec.data]
            m_served = (association_data(served, t.selector, t.mtype)
                        == rec.data)
            m_newest = (association_data(newest_cert, t.selector, t.mtype)
                        == rec.data)
        else:
            matching = [c for c in ca_certs
                        if association_data(c, t.selector, t.mtype)
                        == rec.data]
            m_served = check_issuer(served, matching, unchecked)
            m_newest = check_issuer(newest_cert, matching, unchecked)
        if m_served:
            action = Action.KEEP_SERVED
        elif m_newest:
            action = Action.KEEP_NEWEST
        elif any(not_after(c) > now for c in matching):
            action = Action.KEEP_INDATE
        elif unchecked:
            # Never delete on the strength of a name match alone: the CA
            # might have issued the served or newest certificate.
            action = Action.KEEP_UNCHECKED
        elif matching:
            action = Action.DELETE_EXPIRED
        else:
            action = Action.UNMATCHED
        delete = (action is Action.DELETE_EXPIRED
                  or (action is Action.UNMATCHED and delete_unmatched))
        note = ""
        if unchecked:
            note = "could not check signature for CA %s" % "; ".join(unchecked)
        plan.verdicts.append(Verdict(rec, action, m_served, m_newest, delete,
                                     note))

    plan.refusals = safeguard_refusals(plan.verdicts, params, max_deletions)
    if plan.refused:
        for v in plan.verdicts:
            v.delete = False
    else:
        plan.deletions = [v.record for v in plan.verdicts if v.delete]

    for name in unverifiable:
        plan.warnings.append("could not check signature for CA %s: not "
                             "counted as the issuer, and its records are "
                             "not deleted" % name)
    if not any(v.matches_newest for v in plan.verdicts):
        plan.warnings.append("newest certificate %s has no TLSA record: "
                             "run publish" % newest_file.path)
    if cert_der(served) != cert_der(newest_cert):
        age = now - not_before(newest_cert)
        if age > timedelta(hours=stale_after_hours):
            plan.warnings.append(
                "served certificate is not the newest, which was issued "
                "%d hours ago: has the service reloaded?"
                % (age.total_seconds() // 3600))
    if expiry_warn_days > 0:
        left = not_after(served) - now
        when = not_after(served).strftime("%Y-%m-%d %H:%M UTC")
        if left < timedelta(0):
            plan.warnings.append(
                "served certificate expired %s (%.1f days ago)"
                % (when, -left.total_seconds() / 86400))
        elif left < timedelta(days=expiry_warn_days):
            plan.warnings.append(
                "served certificate expires %s (in %.1f days)"
                % (when, left.total_seconds() / 86400))
    for v in plan.verdicts:
        if v.action in (Action.UNMATCHED, Action.UNLISTED) and not v.delete:
            plan.warnings.append("kept (not managed): %s" % v.record.text())
    return plan
