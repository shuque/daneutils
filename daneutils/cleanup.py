"""cleanup: remove TLSA records that are no longer needed."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional, TextIO

from cryptography import x509

from daneutils import EXIT_ERROR, EXIT_OK, EXIT_REFUSED
from daneutils.certs import CertError, load_ca_certs, load_ee_certs
from daneutils.config import ServiceConfig
from daneutils.dnsops import (DNSClient, DNSError, UpdateRefused,
                              build_delete, format_rrset)
from daneutils.rules import CleanupPlan, plan_cleanup
from daneutils.served import FetchError
from daneutils.tsigkey import KeyFileError


@dataclass
class CleanupOptions:
    dry_run: bool = False
    verbose: bool = False
    delete_unmatched: bool = False
    delete_unlisted: bool = False


def run_cleanup(cfg: ServiceConfig, client: DNSClient,
                fetch: Callable[[ServiceConfig], x509.Certificate],
                opts: CleanupOptions, out: TextIO,
                now: Optional[datetime] = None) -> int:
    if now is None:
        now = datetime.now(timezone.utc)
    try:
        return _cleanup(cfg, client, fetch, opts, out, now)
    except UpdateRefused as exc:
        print("error: update refused (the RRset may have changed since it "
              "was read): %s; nothing was deleted" % exc, file=out)
        return EXIT_ERROR
    except (CertError, FetchError, DNSError, KeyFileError) as exc:
        print("error: %s" % exc, file=out)
        return EXIT_ERROR


def _lines(out: TextIO, owner, view) -> None:
    for line in format_rrset(owner, view):
        print("  " + line, file=out)


def _report(cfg: ServiceConfig, plan: CleanupPlan, rrset, out: TextIO) -> None:
    owner = cfg.owner
    print("[%s] %s" % (cfg.label, owner), file=out)
    print("Before:", file=out)
    _lines(out, owner, rrset)
    for v in plan.verdicts:
        line = "  %s: %s" % (v.action.value, v.record.text())
        if v.note:
            line += " (%s)" % v.note
        print(line, file=out)
    for w in plan.warnings:
        print("WARNING: %s" % w, file=out)
    for r in plan.refusals:
        print("REFUSED: %s" % r, file=out)


def _print_deletions(cfg, plan, label, out: TextIO) -> None:
    print("%s:" % label, file=out)
    for rec in plan.deletions:
        print("  %s IN TLSA %s" % (cfg.owner, rec.text()), file=out)


def _cleanup(cfg, client, fetch, opts, out, now) -> int:
    ee_certs = load_ee_certs(cfg.certs)
    ca_certs = load_ca_certs(cfg.cacerts) if cfg.cacerts else []
    served = fetch(cfg)
    rrset = client.get_tlsa(cfg.owner)
    plan = plan_cleanup(
        rrset=rrset, params=cfg.params, ee_certs=ee_certs,
        ca_certs=ca_certs, served=served, now=now,
        max_deletions=cfg.max_deletions,
        delete_unmatched=opts.delete_unmatched,
        delete_unlisted=opts.delete_unlisted,
        stale_after_hours=cfg.stale_after,
        expiry_warn_days=cfg.expiry_warn_days)
    if not (plan.has_news or opts.verbose):
        return EXIT_OK
    _report(cfg, plan, rrset, out)
    if plan.refused:
        return EXIT_REFUSED
    if not plan.deletions:
        return EXIT_OK
    if opts.dry_run:
        _print_deletions(cfg, plan, "Would delete", out)
        return EXIT_OK
    msg = build_delete(cfg.zone, cfg.owner, plan.deletions, rrset,
                       client.key)
    client.send_update(msg)
    _print_deletions(cfg, plan, "Deleted", out)
    after = client.get_tlsa(cfg.owner)
    print("After:", file=out)
    _lines(out, cfg.owner, after)
    still = [r for r in plan.deletions if r in after.records]
    if still:
        print("error: read-back: record(s) still present after update: %s"
              % "; ".join(r.text() for r in still), file=out)
        return EXIT_ERROR
    kept = [v.record for v in plan.verdicts if v.matches_served]
    if not any(r in after.records for r in kept):
        print("error: read-back: no remaining record matches the served "
              "certificate", file=out)
        return EXIT_ERROR
    return EXIT_OK
