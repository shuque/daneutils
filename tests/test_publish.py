import io
import os
import tempfile
import unittest
from unittest import mock

import dns.name
import dns.tsig
from cryptography.exceptions import UnsupportedAlgorithm

from daneutils.config import load_config
from daneutils.dnsops import (DNSError, RRsetView, TLSARecord, UpdateRefused,
                              build_delete)
from daneutils.publish import run_publish
from daneutils.tlsa import association_data
from tests.certutil import DAY, make_cert, now_utc, write_pem
from tests.fakedns import FakeDNSClient

OWNER = dns.name.from_text("_443._tcp.www.example.com.")
ZONE = dns.name.from_text("example.com.")
NS1 = dns.name.from_text("ns1.example.com.")
NS2 = dns.name.from_text("ns2.example.com.")


def rec(cert, usage=3, selector=1, mtype=1):
    return TLSARecord(usage, selector, mtype,
                      association_data(cert, selector, mtype))


class PublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        now = now_utc()
        # file names deliberately sort the wrong way round
        self.prev, _ = make_cert("prev", not_before=now - 60 * DAY,
                                 not_after=now + 30 * DAY)
        self.cur, _ = make_cert("cur", not_before=now - 1 * DAY,
                                not_after=now + 89 * DAY)
        self.live = os.path.join(self.dir, "live")
        arch = os.path.join(self.dir, "archive")
        os.makedirs(self.live)
        os.makedirs(arch)
        write_pem(os.path.join(arch, "cert10.pem"), self.prev)
        write_pem(os.path.join(arch, "cert9.pem"), self.cur)
        os.symlink(os.path.join(arch, "cert9.pem"),
                   os.path.join(self.live, "cert.pem"))
        self.arch = arch
        self.client = FakeDNSClient()
        self.client.ns = {NS1: ["192.0.2.1"], NS2: ["192.0.2.2"]}
        self.now = 0.0
        self.sleeps = []

    def cfg(self, **kw):
        values = {"host": "www.example.com", "zone": "example.com",
                  "server": "127.0.0.1", "params": "3 1 1", "ttl": "7200",
                  "certs": os.path.join(self.arch, "cert*.pem"),
                  "propagation_timeout": "30"}
        values.update(kw)
        path = os.path.join(self.dir, "daneutils.conf")
        with open(path, "w") as f:
            f.write("[www]\n" + "".join("%s = %s\n" % kv
                                        for kv in values.items()))
        return load_config(path)["www"]

    def clock(self):
        return self.now

    def sleep(self, secs):
        self.sleeps.append(secs)
        self.now += secs

    def run_pub(self, cfg=None, env=None, **kw):
        out = io.StringIO()
        status = run_publish(cfg or self.cfg(), self.client, out,
                             env=env or {}, sleep=self.sleep,
                             clock=self.clock, **kw)
        return status, out.getvalue()

    def confirm_all(self, view):
        self.client.per_address = {"192.0.2.1": view, "192.0.2.2": view}

    def added(self, msg):
        return [(r.ttl, TLSARecord.from_rdata(x))
                for r in msg.update for x in r]

    def test_adds_missing_record(self):
        self.client.rrsets[OWNER] = RRsetView(7200, [rec(self.prev)])
        self.confirm_all(RRsetView(7200, [rec(self.prev), rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(len(self.client.sent), 1)
        self.assertEqual(self.added(self.client.sent[0]),
                         [(7200, rec(self.cur))])
        self.assertEqual(len(self.client.rrsets[OWNER].records), 2)
        self.assertIn(rec(self.cur).text(), out)

    def test_already_present_no_update(self):
        self.client.rrsets[OWNER] = RRsetView(
            7200, [rec(self.prev), rec(self.cur)])
        self.confirm_all(RRsetView(7200, [rec(self.prev), rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.client.sent, [])
        head, sep, rrset = out.partition("\nRRset:\n")
        self.assertTrue(sep, out)
        self.assertIn("Already published (nothing to do):", head)
        self.assertIn(rec(self.cur).text(), head)
        self.assertNotIn(rec(self.prev).text(), head)
        self.assertIn(rec(self.prev).text(), rrset)

    def test_partly_published_lists_present_and_added(self):
        ca, ca_key = make_cert("ca", is_ca=True)
        leaf, _ = make_cert("leaf", issuer=(ca, ca_key))
        os.remove(os.path.join(self.arch, "cert9.pem"))
        os.remove(os.path.join(self.arch, "cert10.pem"))
        write_pem(os.path.join(self.arch, "cert1.pem"), leaf)
        write_pem(os.path.join(self.arch, "chain1.pem"), ca)
        cfg = self.cfg(params="3 1 1 2 1 1",
                       cacerts=os.path.join(self.arch, "chain*.pem"))
        self.client.rrsets[OWNER] = RRsetView(7200, [rec(leaf, 3, 1, 1)])
        status, out = self.run_pub(cfg=cfg, wait=False)
        self.assertEqual(status, 0, out)
        present, sep, added = out.partition("\nAdded:\n")
        self.assertTrue(sep, out)
        self.assertIn("Already published:", present)
        self.assertNotIn("nothing to do", present)
        self.assertIn(rec(leaf, 3, 1, 1).text(), present)
        self.assertNotIn(rec(ca, 2, 1, 1).text(), present)
        self.assertIn(rec(ca, 2, 1, 1).text(), added.split("RRset now:")[0])

    def test_new_rrset_uses_config_ttl(self):
        self.confirm_all(RRsetView(7200, [rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0]),
                         [(7200, rec(self.cur))])
        self.assertEqual(self.client.rrsets[OWNER].ttl, 7200)

    def test_existing_ttl_wins_with_warning(self):
        self.client.rrsets[OWNER] = RRsetView(3600, [rec(self.prev)])
        self.confirm_all(RRsetView(3600, [rec(self.prev), rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0]),
                         [(3600, rec(self.cur))])
        self.assertIn("TTL", out)

    def test_renewed_lineage_used(self):
        # lineage points at the older cert: it must win over "newest"
        pdir = os.path.join(self.dir, "live-prev")
        os.makedirs(pdir)
        os.symlink(os.path.join(self.arch, "cert10.pem"),
                   os.path.join(pdir, "cert.pem"))
        self.confirm_all(RRsetView(7200, [rec(self.prev)]))
        status, out = self.run_pub(env={"RENEWED_LINEAGE": pdir})
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0])[0][1],
                         rec(self.prev))

    def test_renewed_lineage_not_in_certs_refused(self):
        other, _ = make_cert("other")
        odir = os.path.join(self.dir, "live-other")
        os.makedirs(odir)
        write_pem(os.path.join(odir, "cert.pem"), other)
        status, out = self.run_pub(env={"RENEWED_LINEAGE": odir})
        self.assertEqual(status, 1)
        self.assertEqual(self.client.sent, [])
        self.assertIn(odir, out)

    def test_cert_arg_used(self):
        self.confirm_all(RRsetView(7200, [rec(self.prev)]))
        status, out = self.run_pub(
            cert_arg=os.path.join(self.arch, "cert10.pem"))
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0])[0][1],
                         rec(self.prev))

    def test_newest_by_dates(self):
        self.confirm_all(RRsetView(7200, [rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0])[0][1], rec(self.cur))

    def test_newest_by_dates_names_swapped(self):
        # now the lexically greatest name is also the newest; swap so the
        # lexically greatest is the older one
        os.rename(os.path.join(self.arch, "cert9.pem"),
                  os.path.join(self.arch, "cert0.pem"))
        os.rename(os.path.join(self.arch, "cert10.pem"),
                  os.path.join(self.arch, "cert9.pem"))
        self.confirm_all(RRsetView(7200, [rec(self.cur)]))
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.added(self.client.sent[0])[0][1], rec(self.cur))

    def test_zone_ns_error_is_unconfirmed(self):
        self.client.zone_ns_error = "SERVFAIL"
        status, out = self.run_pub()
        self.assertEqual(status, 3, out)
        self.assertIn("WARNING", out)
        self.assertIn("SERVFAIL", out)

    def test_zone_ns_error_when_already_published(self):
        self.client.rrsets[OWNER] = RRsetView(7200, [rec(self.cur)])
        self.client.zone_ns_error = "SERVFAIL"
        status, out = self.run_pub()
        self.assertEqual(status, 3, out)
        self.assertEqual(self.client.sent, [])

    def test_update_is_signed_with_client_key(self):
        key = dns.tsig.Key("k.example.com.", b"secret", "hmac-sha256")
        self.client.key = key
        status, out = self.run_pub(wait=False)
        self.assertEqual(status, 0, out)
        self.assertEqual(self.client.sent[0].keyname, key.name)
        self.assertTrue(self.client.sent[0].had_tsig)

    def test_update_refused_is_error(self):
        self.client.fail_next_update = "REFUSED"
        status, out = self.run_pub()
        self.assertEqual(status, 1)
        self.assertIn("REFUSED", out)
        self.assertEqual(out.count("update refused"), 1, out)
        self.assertNotIn("outcome unknown", out)

    def test_update_failure_outcome_unknown(self):
        self.client.update_error = DNSError("127.0.0.1: timed out")
        status, out = self.run_pub()
        self.assertEqual(status, 1)
        self.assertIn("outcome unknown", out)
        self.assertIn("timed out", out)
        self.assertIn("rerun publish", out)

    def test_readback_failure_after_update(self):
        self.client.readback_error = "127.0.0.1: timed out"
        status, out = self.run_pub()
        self.assertEqual(status, 1)
        self.assertIn("could not be confirmed", out)
        self.assertIn("rerun publish", out)

    def test_cacerts_not_loaded_without_ca_usage(self):
        cfg = self.cfg(cacerts=os.path.join(self.dir, "nochain*.pem"))
        status, out = self.run_pub(cfg=cfg, wait=False)
        self.assertEqual(status, 0, out)

    def test_unsupported_key_is_error(self):
        with mock.patch("daneutils.publish.association_data",
                        side_effect=UnsupportedAlgorithm("unsupported key")):
            status, out = self.run_pub(wait=False)
        self.assertEqual(status, 1)
        self.assertIn("error:", out)
        self.assertIn("unsupported key", out)
        self.assertEqual(self.client.sent, [])

    def test_readback_missing_is_error(self):
        self.client.drop_updates = True
        status, out = self.run_pub()
        self.assertEqual(status, 1)
        self.assertEqual(len(self.client.sent), 1)

    def test_propagation_unconfirmed_exit_3(self):
        good = RRsetView(7200, [rec(self.cur)])
        old = RRsetView(7200, [rec(self.prev)])
        self.client.per_address = {"192.0.2.1": good, "192.0.2.2": old}
        status, out = self.run_pub()
        self.assertEqual(status, 3, out)
        self.assertIn("ns2.example.com", out)
        self.assertNotIn("ns1.example.com", out)
        self.assertTrue(self.sleeps)
        self.assertLessEqual(self.now, 30 + 10)

    def test_unreachable_ns_unconfirmed(self):
        self.client.per_address = {
            "192.0.2.1": RRsetView(7200, [rec(self.cur)]),
            "192.0.2.2": None}
        status, out = self.run_pub()
        self.assertEqual(status, 3, out)
        self.assertIn("ns2.example.com", out)

    def test_ns_confirmed_on_later_poll(self):
        good = RRsetView(7200, [rec(self.cur)])
        self.client.per_address = {
            "192.0.2.1": good,
            "192.0.2.2": lambda n: good if n >= 2 else None}
        status, out = self.run_pub()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.sleeps, [10.0, 10.0])

    def test_propagation_skip(self):
        good = RRsetView(7200, [rec(self.cur)])
        self.client.per_address = {"192.0.2.1": good, "192.0.2.2": None}
        status, out = self.run_pub(
            cfg=self.cfg(propagation_skip="ns2.example.com"))
        self.assertEqual(status, 0, out)
        self.assertNotIn("192.0.2.2", self.client.tlsa_at_calls)

    def test_all_ns_skipped_ok_with_note(self):
        status, out = self.run_pub(
            cfg=self.cfg(propagation_skip="ns1.example.com ns2.example.com"))
        self.assertEqual(status, 0, out)
        self.assertIn("nothing to check", out)
        self.assertEqual(self.client.tlsa_at_calls, [])

    def test_no_ns_unconfirmed(self):
        self.client.ns = {}
        status, out = self.run_pub()
        self.assertEqual(status, 3, out)
        self.assertIn("WARNING", out)

    def test_no_wait(self):
        status, out = self.run_pub(wait=False)
        self.assertEqual(status, 0, out)
        self.assertEqual(self.client.tlsa_at_calls, [])
        self.assertEqual(len(self.client.sent), 1)

    def test_ca_usage_record(self):
        ca, ca_key = make_cert("ca", is_ca=True)
        other_ca, _ = make_cert("other-ca", is_ca=True)
        leaf, _ = make_cert("leaf", issuer=(ca, ca_key))
        os.remove(os.path.join(self.arch, "cert9.pem"))
        os.remove(os.path.join(self.arch, "cert10.pem"))
        write_pem(os.path.join(self.arch, "cert1.pem"), leaf)
        write_pem(os.path.join(self.arch, "chain1.pem"), other_ca, ca)
        cfg = self.cfg(params="3 1 1 2 1 1",
                       cacerts=os.path.join(self.arch, "chain*.pem"))
        status, out = self.run_pub(cfg=cfg, wait=False)
        self.assertEqual(status, 0, out)
        got = [r for _, r in self.added(self.client.sent[0])]
        self.assertEqual(got, [rec(leaf, 3, 1, 1), rec(ca, 2, 1, 1)])

    def test_ca_usage_no_issuer_is_error(self):
        other_ca, _ = make_cert("other-ca", is_ca=True)
        write_pem(os.path.join(self.arch, "chain1.pem"), other_ca)
        cfg = self.cfg(params="2 1 1",
                       cacerts=os.path.join(self.arch, "chain*.pem"))
        status, out = self.run_pub(cfg=cfg, wait=False)
        self.assertEqual(status, 1)
        self.assertEqual(self.client.sent, [])


class FakeDNSClientTest(unittest.TestCase):
    """The fake's handling of delete prerequisites (used by cleanup tests)"""

    def setUp(self):
        a, _ = make_cert("a")
        b, _ = make_cert("b")
        self.ra, self.rb = rec(a), rec(b)
        self.client = FakeDNSClient()
        self.client.rrsets[OWNER] = RRsetView(300, [self.ra, self.rb])

    def delete(self, expected):
        return build_delete(ZONE, OWNER, [self.rb], expected, None)

    def test_delete_applies_when_prerequisite_holds(self):
        self.client.send_update(
            self.delete(RRsetView(300, [self.ra, self.rb])))
        self.assertEqual(self.client.get_tlsa(OWNER).records, [self.ra])

    def test_prerequisite_mismatch_refused(self):
        with self.assertRaises(UpdateRefused) as ctx:
            self.client.send_update(self.delete(RRsetView(300, [self.ra])))
        self.assertEqual(ctx.exception.rcode_text, "NXRRSET")
        self.assertEqual(len(self.client.get_tlsa(OWNER).records), 2)

    def test_before_update_simulates_concurrent_change(self):
        def change(c):
            c.rrsets[OWNER].records.append(rec(make_cert("c")[0]))
        self.client.before_update = change
        with self.assertRaises(UpdateRefused):
            self.client.send_update(
                self.delete(RRsetView(300, [self.ra, self.rb])))

    def test_deleting_last_record_removes_rrset(self):
        self.client.send_update(
            self.delete(RRsetView(300, [self.ra, self.rb])))
        # build_delete refuses to empty an RRset, so apply the second
        # deletion through the fake's update logic directly
        self.client._apply_updates(build_delete(
            ZONE, OWNER, [self.ra], RRsetView(300, [self.ra, self.rb]), None))
        self.assertFalse(self.client.get_tlsa(OWNER).exists)


if __name__ == "__main__":
    unittest.main()
