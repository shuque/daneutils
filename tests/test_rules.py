import unittest
from datetime import timedelta

from daneutils.certs import CertFile
from daneutils.dnsops import RRsetView, TLSARecord
from daneutils.rules import Action, plan_cleanup
from daneutils.tlsa import TLSAType, association_data
from tests.certutil import DAY, make_cert, now_utc

T311 = TLSAType(3, 1, 1)


def R(cert, u=3, s=1, m=1):
    return TLSARecord(u, s, m, association_data(cert, s, m))


def view(*records):
    return RRsetView(300, list(records))


class RulesTest(unittest.TestCase):
    def setUp(self):
        self.now = now_utc()
        n = self.now
        self.ca, self.ca_key = make_cert("ca", is_ca=True,
                                         not_before=n - 400 * DAY)
        iss = (self.ca, self.ca_key)
        self.old, _ = make_cert("old", issuer=iss, not_before=n - 100 * DAY,
                                not_after=n - DAY)
        self.prev, _ = make_cert("prev", issuer=iss, not_before=n - 60 * DAY,
                                 not_after=n + 30 * DAY)
        self.cur, _ = make_cert("cur", issuer=iss, not_before=n - timedelta(hours=1),
                                not_after=n + 60 * DAY)
        self.ees = [CertFile("/c/%s.pem" % name, c) for name, c in
                    (("old", self.old), ("prev", self.prev),
                     ("cur", self.cur))]

    def plan(self, rrset, served=None, ees=None, **kw):
        kw.setdefault("params", [T311])
        kw.setdefault("ca_certs", [self.ca])
        kw.setdefault("max_deletions", 3)
        return plan_cleanup(rrset=rrset, ee_certs=ees or self.ees,
                            served=served or self.cur, now=self.now, **kw)

    def test_spec_table(self):
        p = self.plan(view(R(self.old), R(self.prev), R(self.cur)))
        self.assertEqual([v.action for v in p.verdicts],
                         [Action.DELETE_EXPIRED, Action.KEEP_INDATE,
                          Action.KEEP_SERVED])
        self.assertEqual(p.deletions, [R(self.old)])
        self.assertEqual(p.refusals, [])
        self.assertEqual(p.warnings, [])
        self.assertFalse(p.refused)
        self.assertTrue(p.has_news)

    def test_rollover_window(self):
        p = self.plan(view(R(self.prev), R(self.cur)), served=self.prev)
        self.assertEqual([v.action for v in p.verdicts],
                         [Action.KEEP_SERVED, Action.KEEP_NEWEST])
        self.assertEqual(p.deletions, [])
        self.assertEqual(p.warnings, [])
        self.assertFalse(p.has_news)
        n = self.now
        cur2, _ = make_cert("cur2", issuer=(self.ca, self.ca_key),
                            not_before=n - timedelta(hours=25),
                            not_after=n + 60 * DAY)
        ees = [self.ees[1], CertFile("/c/cur2.pem", cur2)]
        p = self.plan(view(R(self.prev), R(cur2)), served=self.prev, ees=ees)
        self.assertTrue(any("stale" in w or "reload" in w
                            for w in p.warnings))
        cur3, _ = make_cert("cur3", issuer=(self.ca, self.ca_key),
                            not_before=n - timedelta(hours=1),
                            not_after=n + 60 * DAY)
        ees = [self.ees[1], CertFile("/c/cur3.pem", cur3)]
        p = self.plan(view(R(self.prev), R(cur3)), served=self.prev, ees=ees)
        self.assertEqual(p.warnings, [])

    def test_served_unmatched_refuses(self):
        p = self.plan(view(R(self.old), R(self.prev)))
        self.assertTrue(p.refused)
        self.assertIn("served certificate matches no published 3 1 1 record",
                      p.refusals[0])
        self.assertEqual(p.deletions, [])
        self.assertFalse(any(v.delete for v in p.verdicts))

    def test_missing_rrset_refused(self):
        p = self.plan(RRsetView(None, []))
        self.assertTrue(p.refused)
        self.assertIn("possible DANE outage", p.refusals[0])
        self.assertEqual(p.deletions, [])

    def test_unlisted_reported_not_deleted(self):
        rs = view(R(self.cur), R(self.cur, 3, 0, 1), R(self.old, 1, 1, 1))
        p = self.plan(rs)
        self.assertEqual([v.action for v in p.verdicts],
                         [Action.KEEP_SERVED, Action.UNLISTED,
                          Action.UNLISTED])
        self.assertEqual(p.deletions, [])
        kept = [w for w in p.warnings if w.startswith("kept (not managed)")]
        self.assertEqual(len(kept), 2)
        p = self.plan(rs, delete_unlisted=True)
        self.assertEqual(p.deletions, [R(self.cur, 3, 0, 1),
                                       R(self.old, 1, 1, 1)])
        self.assertEqual(p.refusals, [])

    def test_delete_unlisted_cannot_remove_served(self):
        p = self.plan(view(R(self.cur, 3, 0, 1)), delete_unlisted=True)
        self.assertTrue(p.refused)
        self.assertIn("possible DANE outage", p.refusals[0])
        self.assertEqual(p.deletions, [])

    def test_unmatched(self):
        stranger, _ = make_cert("stranger")
        rs = view(R(self.cur), R(stranger))
        p = self.plan(rs)
        self.assertEqual(p.verdicts[1].action, Action.UNMATCHED)
        self.assertEqual(p.deletions, [])
        self.assertTrue(any(w.startswith("kept (not managed)")
                            for w in p.warnings))
        p = self.plan(rs, delete_unmatched=True)
        self.assertEqual(p.deletions, [R(stranger)])

    def test_max_deletions(self):
        olds = []
        for i in range(4):
            c, _ = make_cert("o%d" % i, issuer=(self.ca, self.ca_key),
                             not_before=self.now - (200 + i) * DAY,
                             not_after=self.now - (10 + i) * DAY)
            olds.append(c)
        ees = self.ees + [CertFile("/c/o%d.pem" % i, c)
                          for i, c in enumerate(olds)]
        rs = view(R(self.cur), *[R(c) for c in olds])
        p = self.plan(rs, ees=ees, max_deletions=3)
        self.assertTrue(p.refused)
        self.assertIn("--max-deletions", p.refusals[0])
        self.assertIn("4", p.refusals[0])
        self.assertEqual(p.deletions, [])
        p = self.plan(rs, ees=ees, max_deletions=4)
        self.assertEqual(len(p.deletions), 4)
        self.assertEqual(p.refusals, [])

    def test_newest_without_record_warns_but_deletes_expired(self):
        p = self.plan(view(R(self.old), R(self.prev)), served=self.prev)
        self.assertTrue(any("run publish" in w for w in p.warnings))
        self.assertTrue(any("/c/cur.pem" in w for w in p.warnings))
        self.assertEqual(p.deletions, [R(self.old)])
        self.assertEqual(p.refusals, [])

    def test_safeguards_b_c_d_and_e(self):
        from daneutils.rules import Verdict, safeguard_refusals
        served = Verdict(R(self.cur), Action.KEEP_SERVED, True, True)
        newest_only = Verdict(R(self.prev), Action.KEEP_NEWEST, False, True)
        other = Verdict(R(self.old), Action.DELETE_EXPIRED, delete=True)
        params = [T311]

        def refs(vs, mx=3):
            return safeguard_refusals(vs, params, mx)
        self.assertEqual(refs([served, other]), [])
        # (b) served record removed, another record remains
        gone = Verdict(R(self.cur), Action.KEEP_SERVED, True, False, True)
        r = refs([gone, Verdict(R(self.prev), Action.KEEP_INDATE)])
        self.assertTrue(any("served" in x for x in r))
        # (c) newest record removed, served record remains
        gone_n = Verdict(R(self.prev), Action.KEEP_NEWEST, False, True, True)
        served2 = Verdict(R(self.cur), Action.KEEP_SERVED, True, False)
        r = refs([served2, gone_n])
        self.assertEqual(len(r), 1)
        self.assertIn("newest", r[0])
        self.assertEqual(refs([served2, newest_only]), [])
        # (d) every record removed
        r = refs([gone, gone_n])
        self.assertTrue(any("every record in the RRset" in x for x in r))
        # (e) count
        r = refs([served, other, other, other], mx=2)
        self.assertIn("--max-deletions", r[0])

    def test_ca_usage(self):
        other, _ = make_cert("other", is_ca=True, not_before=self.now - 400 * DAY,
                             not_after=self.now - DAY)
        T211 = TLSAType(2, 1, 1)
        p = self.plan(view(R(self.ca, 2, 1, 1), R(other, 2, 1, 1)),
                      params=[T211], ca_certs=[self.ca, other])
        self.assertEqual([v.action for v in p.verdicts],
                         [Action.KEEP_SERVED, Action.DELETE_EXPIRED])
        self.assertEqual(p.deletions, [R(other, 2, 1, 1)])
        self.assertEqual(p.warnings, [])

    def test_ca_same_name_different_key_not_served(self):
        fake, _ = make_cert("ca", is_ca=True)  # same name, different key
        self.assertEqual(fake.subject, self.ca.subject)
        p = self.plan(view(R(fake, 2, 1, 1)), params=[TLSAType(2, 1, 1)],
                      ca_certs=[fake])
        self.assertTrue(p.refused)
        self.assertIn("possible DANE outage", p.refusals[0])

    def test_ca_unverifiable_warns_and_not_issuer(self):
        from unittest import mock
        with mock.patch("daneutils.rules.issued_by", return_value=None):
            p = self.plan(view(R(self.ca, 2, 1, 1)),
                          params=[TLSAType(2, 1, 1)])
        self.assertTrue(p.refused)
        self.assertTrue(any("ca" in w and "signature" in w
                            for w in p.warnings))

    def test_expired_unverifiable_ca_record_not_deleted(self):
        from unittest import mock
        n = self.now
        expired_ca, _ = make_cert("ca", is_ca=True,
                                  not_before=n - 400 * DAY,
                                  not_after=n - DAY)
        T211 = TLSAType(2, 1, 1)
        rs = view(R(self.cur), R(expired_ca, 2, 1, 1))
        with mock.patch("daneutils.rules.issued_by", return_value=None):
            p = self.plan(rs, params=[T311, T211], ca_certs=[expired_ca])
        self.assertEqual(p.refusals, [])
        self.assertEqual(p.deletions, [])
        v = p.verdicts[1]
        self.assertFalse(v.delete)
        self.assertFalse(v.matches_served)
        self.assertFalse(v.matches_newest)
        self.assertTrue(v.action.value.startswith("keep"), v.action)
        self.assertIn("could not check signature for CA CN=ca", v.note)
        self.assertTrue(any("signature" in w for w in p.warnings))

    def test_unverifiable_ca_not_served_match_for_safeguards(self):
        from unittest import mock
        T211 = TLSAType(2, 1, 1)
        rs = view(R(self.ca, 2, 1, 1), R(self.old))
        with mock.patch("daneutils.rules.issued_by", return_value=None):
            p = self.plan(rs, params=[T311, T211])
        self.assertTrue(p.refused)
        self.assertIn("possible DANE outage", p.refusals[0])
        self.assertEqual(p.deletions, [])

    def test_every_matching_ca_is_checked(self):
        from unittest import mock
        from daneutils import certs
        twin, _ = make_cert("ca", is_ca=True, key=self.ca_key,
                            not_before=self.now - 400 * DAY)
        T211 = TLSAType(2, 1, 1)
        self.assertEqual(R(twin, 2, 1, 1), R(self.ca, 2, 1, 1))

        def fake(leaf, ca):
            if ca is twin:
                return None
            return certs.issued_by(leaf, ca)
        with mock.patch("daneutils.rules.issued_by", side_effect=fake):
            p = self.plan(view(R(self.ca, 2, 1, 1)), params=[T211],
                          ca_certs=[self.ca, twin])
        self.assertEqual(p.verdicts[0].action, Action.KEEP_SERVED)
        self.assertEqual(p.refusals, [])
        self.assertTrue(any("could not check signature" in w
                            for w in p.warnings), p.warnings)

    def test_expired_served_certificate_worded_as_expired(self):
        n = self.now
        gone, _ = make_cert("gone", issuer=(self.ca, self.ca_key),
                            not_before=n - 90 * DAY,
                            not_after=n - 3 * DAY)
        ees = self.ees + [CertFile("/c/gone.pem", gone)]
        p = self.plan(view(R(gone), R(self.cur)), served=gone, ees=ees)
        exp = [w for w in p.warnings if "served certificate expire" in w]
        self.assertEqual(len(exp), 1, p.warnings)
        self.assertIn("expired", exp[0])
        self.assertIn("3.0 days ago", exp[0])
        self.assertNotIn("in -", exp[0])

    def test_expiry_warning(self):
        n = self.now
        soon, _ = make_cert("soon", issuer=(self.ca, self.ca_key),
                            not_before=n - timedelta(minutes=30),
                            not_after=n + 5 * DAY)
        ees = self.ees + [CertFile("/c/soon.pem", soon)]
        rs = view(R(soon))
        p = self.plan(rs, served=soon, ees=ees, expiry_warn_days=14)
        self.assertTrue(any("expires" in w for w in p.warnings))
        p = self.plan(rs, served=soon, ees=ees, expiry_warn_days=0)
        self.assertEqual(p.warnings, [])


if __name__ == "__main__":
    unittest.main()
