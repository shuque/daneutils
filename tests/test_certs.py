import os
import tempfile
import unittest
from unittest import mock

from daneutils import certs
from tests.certutil import DAY, make_cert, now_utc, write_pem


class CertsTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = td.name

    def p(self, *parts):
        return os.path.join(self.tmp, *parts)

    def test_load_multi_cert_file(self):
        ca = make_cert("CA", is_ca=True)
        leaf = make_cert("leaf", issuer=ca)
        path = write_pem(self.p("chain.pem"), leaf[0], ca[0])
        loaded = certs.load_pem_certs(path)
        self.assertEqual([certs.cert_der(c) for c in loaded],
                         [certs.cert_der(leaf[0]), certs.cert_der(ca[0])])

    def test_ee_uses_first_cert_of_chain_file(self):
        ca = make_cert("CA", is_ca=True)
        leaf = make_cert("leaf", issuer=ca)
        write_pem(self.p("fullchain.pem"), leaf[0], ca[0])
        got = certs.load_ee_certs([self.p("full*.pem")])
        self.assertEqual(len(got), 1)
        self.assertEqual(certs.cert_der(got[0].cert), certs.cert_der(leaf[0]))

    def test_empty_glob_is_error(self):
        with self.assertRaises(certs.CertError):
            certs.load_ee_certs([self.p("nope*.pem")])
        with self.assertRaises(certs.CertError):
            certs.load_ca_certs([self.p("nope*.pem")])

    def test_not_a_certificate(self):
        from cryptography.hazmat.primitives import serialization
        key = make_cert("x")[1]
        with open(self.p("key.pem"), "wb") as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
        with self.assertRaises(certs.CertError):
            certs.load_pem_certs(self.p("key.pem"))
        with self.assertRaises(certs.CertError):
            certs.load_ee_certs([self.p("key.pem")])

    def test_dedupe_symlink(self):
        os.makedirs(self.p("archive"))
        os.makedirs(self.p("live"))
        write_pem(self.p("archive", "cert2.pem"), make_cert("a")[0])
        os.symlink(self.p("archive", "cert2.pem"), self.p("live", "cert.pem"))
        got = certs.load_ee_certs([self.p("archive", "cert*.pem"),
                                   self.p("live", "cert.pem")])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].path,
                         os.path.realpath(self.p("archive", "cert2.pem")))

    def test_load_ca_certs_dedupes(self):
        ca = make_cert("CA", is_ca=True)[0]
        write_pem(self.p("a.pem"), ca)
        write_pem(self.p("b.pem"), ca)
        self.assertEqual(len(certs.load_ca_certs([self.p("*.pem")])), 1)

    def test_newest_by_dates_not_name(self):
        now = now_utc()
        old = make_cert("old", not_before=now - 20 * DAY,
                        not_after=now + 10 * DAY)[0]
        new = make_cert("new", not_before=now - 5 * DAY,
                        not_after=now + 80 * DAY)[0]
        write_pem(self.p("cert10.pem"), old)
        write_pem(self.p("cert9.pem"), new)
        got = certs.newest(certs.load_ee_certs([self.p("cert*.pem")]))
        self.assertEqual(os.path.basename(got.path), "cert9.pem")

    def test_newest_tie_broken_by_not_after(self):
        now = now_utc()
        nb = now - 5 * DAY
        short = make_cert("s", not_before=nb, not_after=now + 10 * DAY)[0]
        long_ = make_cert("l", not_before=nb, not_after=now + 90 * DAY)[0]
        write_pem(self.p("cert1.pem"), long_)
        write_pem(self.p("cert2.pem"), short)
        got = certs.newest(certs.load_ee_certs([self.p("cert*.pem")]))
        self.assertEqual(os.path.basename(got.path), "cert1.pem")

    def test_newest_empty(self):
        with self.assertRaises(certs.CertError):
            certs.newest([])

    def test_dates_are_aware_utc(self):
        good = make_cert("good")[0]
        now = now_utc()
        bad = make_cert("bad", not_before=now - 30 * DAY,
                        not_after=now - DAY)[0]
        self.assertIsNotNone(certs.not_after(good).tzinfo)
        self.assertIsNotNone(certs.not_before(good).tzinfo)
        self.assertGreater(certs.not_after(good), now_utc())
        self.assertLess(certs.not_after(bad), now_utc())

    def _check_issued_by(self):
        for kind in ("rsa", "ec", "ed25519"):
            with self.subTest(kind=kind):
                ca = make_cert("CA", key_kind=kind, is_ca=True)
                other = make_cert("CA", key_kind=kind, is_ca=True)
                leaf = make_cert("leaf", issuer=ca)[0]
                self.assertIs(certs.issued_by(leaf, ca[0]), True)
                self.assertIs(certs.issued_by(leaf, other[0]), False)
                diff = make_cert("Other CA", key_kind=kind, is_ca=True)
                self.assertIs(certs.issued_by(leaf, diff[0]), False)

    def test_issued_by(self):
        self._check_issued_by()

    def test_issued_by_fallback_path(self):
        with mock.patch.object(certs, "_has_direct_verify",
                               return_value=False):
            self._check_issued_by()

    def test_issued_by_unsupported_issuer_key_is_unknown(self):
        ca = make_cert("CA", is_ca=True)[0]
        leaf = mock.Mock(issuer=ca.subject)
        leaf.verify_directly_issued_by.side_effect = TypeError("key type")
        self.assertIsNone(certs.issued_by(leaf, ca))


if __name__ == "__main__":
    unittest.main()
