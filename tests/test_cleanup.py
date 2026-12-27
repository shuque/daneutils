import io
import os
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

import dns.name
from cryptography.exceptions import UnsupportedAlgorithm

from daneutils import EXIT_ERROR, EXIT_OK, EXIT_REFUSED
from daneutils.cleanup import CleanupOptions, run_cleanup
from daneutils.config import load_config
from daneutils.dnsops import DNSError, RRsetView, TLSARecord
from daneutils.served import FetchError
from daneutils.tlsa import association_data
from tests.certutil import DAY, make_cert, now_utc, write_pem
from tests.fakedns import FakeDNSClient

OWNER = dns.name.from_text("_443._tcp.www.example.com.")


def R(cert, u=3, s=1, m=1):
    return TLSARecord(u, s, m, association_data(cert, s, m))


def view(*records):
    return RRsetView(300, list(records))


class CleanupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        n = now_utc()
        self.now = n
        ca, ca_key = make_cert("ca", is_ca=True, not_before=n - 400 * DAY)
        iss = (ca, ca_key)
        self.old, _ = make_cert("old", issuer=iss, not_before=n - 100 * DAY,
                                not_after=n - DAY)
        self.prev, _ = make_cert("prev", issuer=iss,
                                 not_before=n - 60 * DAY,
                                 not_after=n + 30 * DAY)
        self.cur, _ = make_cert("cur", issuer=iss,
                                not_before=n - timedelta(hours=1),
                                not_after=n + 60 * DAY)
        for name in ("old", "prev", "cur"):
            write_pem(os.path.join(self.dir, name + ".pem"),
                      getattr(self, name))
        self.client = FakeDNSClient()
        self.served = self.cur

    def cfg(self, **kw):
        values = {"host": "www.example.com", "zone": "example.com",
                  "server": "127.0.0.1", "params": "3 1 1",
                  "certs": os.path.join(self.dir, "*.pem")}
        values.update(kw)
        path = os.path.join(self.dir, "daneutils.conf")
        with open(path, "w") as f:
            f.write("[www]\n" + "".join("%s = %s\n" % kv
                                        for kv in values.items()))
        return load_config(path)["www"]

    def run_cl(self, cfg=None, fetch=None, **kw):
        out = io.StringIO()
        status = run_cleanup(cfg or self.cfg(), self.client,
                             fetch or (lambda c: self.served),
                             CleanupOptions(**kw), out, now=self.now)
        return status, out.getvalue()

    def test_quiet_when_nothing_to_do(self):
        self.client.rrsets[OWNER] = view(R(self.prev), R(self.cur))
        status, text = self.run_cl()
        self.assertEqual((status, text), (EXIT_OK, ""))
        self.assertEqual(self.client.sent, [])

    def test_verbose_prints_analysis(self):
        self.client.rrsets[OWNER] = view(R(self.prev), R(self.cur))
        status, text = self.run_cl(verbose=True)
        self.assertEqual(status, EXIT_OK)
        self.assertIn("Before:", text)

    def test_actions_heading_between_rrset_and_verdicts(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        status, text = self.run_cl(dry_run=True)
        self.assertEqual(status, EXIT_OK)
        lines = text.splitlines()
        i = lines.index("Actions:")
        self.assertGreater(i, lines.index("Before:"))
        self.assertTrue(all(" IN TLSA " in l
                            for l in lines[lines.index("Before:") + 1:i]))
        self.assertTrue(lines[i + 1].startswith("  delete "), lines[i + 1])

    def test_deletes_expired(self):
        before = [R(self.old), R(self.prev), R(self.cur)]
        self.client.rrsets[OWNER] = view(*before)
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_OK, text)
        self.assertEqual(len(self.client.sent), 1)
        prereq = [TLSARecord.from_rdata(r)
                  for rrset in self.client.sent[0].prerequisite
                  for r in rrset]
        self.assertEqual(set(prereq), set(before))
        self.assertEqual(self.client.rrsets[OWNER].records,
                         [R(self.prev), R(self.cur)])
        head, after = text.split("After:")
        self.assertEqual(head.count("IN TLSA"), 3 + 1)  # Before + Deleted
        self.assertEqual(after.count("IN TLSA"), 2)
        self.assertIn("Deleted:", text)

    def test_dry_run_sends_nothing(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        status, text = self.run_cl(dry_run=True)
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(self.client.sent, [])
        self.assertIn("Would delete:", text)
        self.assertEqual(len(self.client.rrsets[OWNER].records), 3)

    def test_refusal_exit_2_no_update(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev))
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_REFUSED)
        self.assertEqual(self.client.sent, [])
        self.assertIn("outage", text)

    def test_missing_rrset_refused(self):
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_REFUSED)
        self.assertEqual(self.client.sent, [])

    def test_no_cert_files_is_error_no_update(self):
        self.client.rrsets[OWNER] = view(R(self.cur))
        status, text = self.run_cl(
            cfg=self.cfg(certs=os.path.join(self.dir, "nomatch*.pem")))
        self.assertEqual(status, EXIT_ERROR)
        self.assertEqual(self.client.sent, [])
        self.assertIn("error:", text)

    def test_fetch_failure_is_error(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.cur))

        def fetch(cfg):
            raise FetchError("connection refused")
        status, text = self.run_cl(fetch=fetch)
        self.assertEqual(status, EXIT_ERROR)
        self.assertEqual(self.client.sent, [])
        self.assertIn("connection refused", text)

    def test_concurrent_change_refused_by_prereq(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        extra, _ = make_cert("extra")

        def sneak(fake):
            fake.rrsets[OWNER].records.append(R(extra))
        self.client.before_update = sneak
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_ERROR)
        self.assertIn("nothing was deleted", text)
        self.assertIn("changed since it was read", text)
        self.assertEqual(text.count("update refused"), 1, text)
        self.assertIn(R(self.old), self.client.rrsets[OWNER].records)

    def test_refused_rcode_has_no_concurrent_change_hint(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        self.client.fail_next_update = "REFUSED"
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_ERROR)
        self.assertEqual(text.count("update refused"), 1, text)
        self.assertEqual(text.count("REFUSED"), 1, text)
        self.assertNotIn("changed since", text)
        self.assertIn("nothing was deleted", text)

    def test_update_failure_outcome_unknown(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        self.client.update_error = DNSError("127.0.0.1: timed out")
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_ERROR)
        self.assertIn("outcome unknown", text)
        self.assertIn("timed out", text)
        self.assertIn("Before:", text)
        self.assertIn("backout", text)
        self.assertNotIn("nothing was deleted", text)

    def test_readback_failure_after_update(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        self.client.readback_error = "127.0.0.1: timed out"
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_ERROR)
        self.assertIn("could not be confirmed", text)
        self.assertIn("timed out", text)
        self.assertIn("backout", text)

    def test_cacerts_not_loaded_without_ca_usage(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        cfg = self.cfg(cacerts=os.path.join(self.dir, "nochain*.pem"))
        status, text = self.run_cl(cfg=cfg)
        self.assertEqual(status, EXIT_OK, text)
        self.assertEqual(len(self.client.sent), 1)

    def test_unsupported_served_key_is_error(self):
        self.client.rrsets[OWNER] = view(R(self.prev), R(self.cur))
        served = mock.Mock()
        served.public_bytes.return_value = b"not a real certificate"
        served.public_key.side_effect = UnsupportedAlgorithm(
            "unsupported key type")
        status, text = self.run_cl(fetch=lambda c: served)
        self.assertEqual(status, EXIT_ERROR)
        self.assertIn("error:", text)
        self.assertIn("unsupported key type", text)
        self.assertEqual(self.client.sent, [])

    def test_dropped_update_fails_readback(self):
        self.client.rrsets[OWNER] = view(R(self.old), R(self.prev),
                                         R(self.cur))
        self.client.drop_updates = True
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_ERROR)
        self.assertIn("still present", text)

    def test_warning_only_prints(self):
        self.client.rrsets[OWNER] = view(R(self.cur), R(self.cur, 3, 0, 1))
        status, text = self.run_cl()
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(self.client.sent, [])
        self.assertIn("kept (not managed)", text)


if __name__ == "__main__":
    unittest.main()
