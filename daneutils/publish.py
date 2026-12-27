"""publish: add TLSA records for a new certificate (never deletes)."""

import os
import time
from typing import Callable, List, Mapping, Optional, TextIO

from cryptography.exceptions import UnsupportedAlgorithm

from daneutils import EXIT_ERROR, EXIT_OK, EXIT_UNCONFIRMED
from daneutils.certs import (CertError, CertFile, issued_by, load_ca_certs,
                             load_ee_certs, load_pem_certs, newest)
from daneutils.config import ServiceConfig
from daneutils.dnsops import (DNSClient, DNSError, RRsetView, TLSARecord,
                              UpdateRefused, build_add, format_rrset)
from daneutils.tlsa import association_data
from daneutils.tsigkey import KeyFileError


def choose_cert(cfg: ServiceConfig, cert_arg: Optional[str],
                env: Mapping[str, str]) -> CertFile:
    """--cert, else $RENEWED_LINEAGE/cert.pem, else newest configured cert."""
    if cert_arg:
        certs = load_pem_certs(cert_arg)
        return CertFile(os.path.realpath(cert_arg), certs[0])
    lineage = env.get("RENEWED_LINEAGE")
    if lineage:
        path = os.path.realpath(os.path.join(lineage, "cert.pem"))
        for cf in load_ee_certs(cfg.certs):
            if cf.path == path:
                return cf
        raise CertError("renewed lineage %s is not one of this service's "
                        "certificates" % lineage)
    return newest(load_ee_certs(cfg.certs))


def desired_records(cfg: ServiceConfig, cert: CertFile) -> List[TLSARecord]:
    cas = None
    records = []  # type: List[TLSARecord]
    for p in cfg.params:
        if p.usage in (1, 3):
            subject = cert.cert
        else:
            if cas is None:
                cas = [ca for ca in load_ca_certs(cfg.cacerts)
                       if issued_by(cert.cert, ca) is True]
                if not cas:
                    raise CertError("no CA certificate in cacerts issued %s"
                                    % cert.path)
            subject = cas[0]
        records.append(TLSARecord(
            p.usage, p.selector, p.mtype,
            association_data(subject, p.selector, p.mtype)))
    return records


def _contains_all(view: Optional[RRsetView],
                  wanted: List[TLSARecord]) -> bool:
    return view is not None and all(r in view.records for r in wanted)


def _propagate(cfg: ServiceConfig, client: DNSClient, wanted, out: TextIO,
               poll_interval: float, sleep, clock) -> int:
    try:
        ns = client.zone_ns(cfg.zone)
    except DNSError as exc:
        print("WARNING: cannot get NS set for %s: %s; propagation "
              "unconfirmed" % (cfg.zone, exc), file=out)
        return EXIT_UNCONFIRMED
    if not ns:
        print("WARNING: no name servers found for %s; propagation "
              "unconfirmed" % cfg.zone, file=out)
        return EXIT_UNCONFIRMED
    skip = set(cfg.propagation_skip)
    pending = [n for n in ns if n not in skip]
    if not pending:
        print("Propagation: every name server is in propagation_skip; "
              "nothing to check", file=out)
        return EXIT_OK
    deadline = clock() + cfg.propagation_timeout
    while True:
        pending = [n for n in pending
                   if not any(_contains_all(client.tlsa_at(a, cfg.owner),
                                            wanted) for a in ns[n])]
        if not pending:
            print("Propagation: confirmed on all checked name servers",
                  file=out)
            return EXIT_OK
        if clock() >= deadline:
            break
        sleep(poll_interval)
    print("WARNING: propagation unconfirmed for: %s"
          % ", ".join(str(n) for n in pending), file=out)
    return EXIT_UNCONFIRMED


def run_publish(cfg: ServiceConfig, client: DNSClient, out: TextIO,
                cert_arg: Optional[str] = None,
                env: Optional[Mapping[str, str]] = None, wait: bool = True,
                poll_interval: float = 10.0,
                sleep: Callable[[float], None] = time.sleep,
                clock: Callable[[], float] = time.monotonic) -> int:
    if env is None:
        env = os.environ
    try:
        return _publish(cfg, client, out, cert_arg, env, wait, poll_interval,
                        sleep, clock)
    # ValueError/UnsupportedAlgorithm: e.g. a certificate whose key type
    # cryptography can't handle
    except (CertError, DNSError, KeyFileError, ValueError,
            UnsupportedAlgorithm) as exc:
        print("error: %s" % exc, file=out)
        return EXIT_ERROR


def _publish(cfg, client, out, cert_arg, env, wait, poll_interval, sleep,
             clock) -> int:
    owner = cfg.owner
    if not owner.is_subdomain(cfg.zone):
        raise DNSError("%s is not within zone %s" % (owner, cfg.zone))
    cert = choose_cert(cfg, cert_arg, env)
    wanted = desired_records(cfg, cert)
    print("Certificate: %s" % cert.path, file=out)
    current = client.get_tlsa(owner)
    present = [r for r in wanted if r in current.records]
    missing = [r for r in wanted if r not in current.records]
    if present:
        print("Already published%s:"
              % ("" if missing else " (nothing to do)"), file=out)
        for rec in present:
            print("  %s %d IN TLSA %s" % (owner, current.ttl, rec.text()),
                  file=out)
    if not missing:
        print("RRset:", file=out)
        for line in format_rrset(owner, current):
            print("  " + line, file=out)
    else:
        if current.exists:
            ttl = current.ttl
            if ttl != cfg.ttl:
                print("WARNING: existing RRset TTL %d differs from "
                      "configured ttl %d; using %d" % (ttl, cfg.ttl, ttl),
                      file=out)
        else:
            ttl = cfg.ttl
        try:
            client.send_update(build_add(cfg.zone, owner, ttl, missing,
                                         client.key))
        except UpdateRefused:
            raise  # a definite answer: nothing was added
        except DNSError as exc:
            print("error: update failed, outcome unknown (the records may "
                  "have been added): %s; rerun publish" % exc, file=out)
            return EXIT_ERROR
        print("Added:", file=out)
        for rec in missing:
            print("  %s %d IN TLSA %s" % (owner, ttl, rec.text()), file=out)
        try:
            after = client.get_tlsa(owner)
        except DNSError as exc:
            print("error: update sent, but it could not be confirmed: "
                  "read-back failed: %s; rerun publish" % exc, file=out)
            return EXIT_ERROR
        absent = [r for r in wanted if r not in after.records]
        if absent:
            raise DNSError("read-back: record(s) not present after update: "
                           + "; ".join(r.text() for r in absent))
        print("RRset now:", file=out)
        for line in format_rrset(owner, after):
            print("  " + line, file=out)
    if not wait:
        return EXIT_OK
    return _propagate(cfg, client, wanted, out, poll_interval, sleep, clock)
