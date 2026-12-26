import io
import os
import subprocess
import sys
import tempfile
import unittest

import dns.name

from daneutils import cli
from daneutils.dnsops import DNSError
from daneutils.tsigkey import KeyFileError
from tests.certutil import DAY, make_cert, now_utc, write_pem
from tests.fakedns import FakeDNSClient

TESTCERT = os.path.join(os.path.dirname(__file__), "data", "testcert.pem")
OWNER = dns.name.from_text("_443._tcp.www.example.com.")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        now = now_utc()
        cert, _ = make_cert("cur", not_before=now - DAY,
                            not_after=now + 60 * DAY)
        self.cert = cert
        self.pem = write_pem(os.path.join(self.dir, "cert.pem"), cert)
        self.seen = []
        self.clients = []

    def write_cfg(self, labels=("www",), extra=""):
        path = os.path.join(self.dir, "daneutils.conf")
        with open(path, "w") as f:
            for label in labels:
                f.write("[%s]\nhost = %s.example.com\nzone = example.com\n"
                        "server = 127.0.0.1\nparams = 3 1 1\n"
                        "certs = %s\n%s\n" % (label, label, self.pem, extra))
        return path

    def factory(self, cfg):
        self.seen.append(cfg)
        client = FakeDNSClient()
        self.clients.append(client)
        return client

    def run_main(self, argv, **kw):
        out = io.StringIO()
        kw.setdefault("client_factory", self.factory)
        kw.setdefault("fetch", lambda c: self.cert)
        status = cli.main(argv, out=out, **kw)
        return status, out.getvalue()

    def test_rdata_subcommand(self):
        status, text = self.run_main(["rdata", TESTCERT, "3", "1", "1"])
        self.assertEqual(status, 0)
        self.assertEqual(text.strip(),
                         "3 1 1 ff1628ed04535ce2efb193c42dea08f496b8fbc2629e"
                         "0bd09f1a3d32fb021be4")

    def test_unknown_label(self):
        cfg = self.write_cfg()
        status, _ = self.run_main(["-c", cfg, "publish", "nope"])
        self.assertEqual(status, 1)
        self.assertEqual(self.seen, [])

    def test_missing_config(self):
        status, _ = self.run_main(["-c", os.path.join(self.dir, "none"),
                                   "publish", "www"])
        self.assertEqual(status, 1)

    def test_override_shortcuts(self):
        cfg = self.write_cfg()
        self.run_main(["-c", cfg, "publish", "www", "--max-deletions", "10"])
        self.run_main(["-c", cfg, "publish", "www", "-o",
                       "max_deletions=11"])
        self.run_main(["-c", cfg, "publish", "www", "--server", "192.0.2.9",
                       "--params", "3 1 1 3 0 1"])
        self.assertEqual(self.seen[0].max_deletions, 10)
        self.assertEqual(self.seen[1].max_deletions, 11)
        self.assertEqual(self.seen[2].server, "192.0.2.9")
        self.assertEqual(len(self.seen[2].params), 2)

    def test_bad_override_key(self):
        cfg = self.write_cfg()
        status, _ = self.run_main(["-c", cfg, "publish", "www", "-o",
                                   "bogus=1"])
        self.assertEqual(status, 1)
        status, _ = self.run_main(["-c", cfg, "publish", "www", "-o",
                                   "noequals"])
        self.assertEqual(status, 1)
        self.assertEqual(self.seen, [])

    def test_publish_exit_passthrough(self):
        cfg = self.write_cfg()

        def factory(c):
            client = FakeDNSClient()
            client.zone_ns_error = "no NS"
            return client
        status, text = self.run_main(["-c", cfg, "publish", "www"],
                                     client_factory=factory)
        self.assertEqual(status, 3)
        self.assertIn("Certificate:", text)

    def test_publish_ok_no_wait(self):
        cfg = self.write_cfg()
        status, _ = self.run_main(["-c", cfg, "publish", "www", "--cert",
                                   self.pem, "--no-wait"])
        self.assertEqual(status, 0)
        self.assertIn(OWNER, self.clients[0].rrsets)

    def test_keyfile_error_publish(self):
        cfg = self.write_cfg()

        def factory(c):
            raise KeyFileError("bad key")
        status, _ = self.run_main(["-c", cfg, "publish", "www"],
                                  client_factory=factory)
        self.assertEqual(status, 1)

    def test_dns_error_publish(self):
        cfg = self.write_cfg()

        def factory(c):
            raise DNSError("cannot resolve")
        status, _ = self.run_main(["-c", cfg, "publish", "www"],
                                  client_factory=factory)
        self.assertEqual(status, 1)

    def test_cleanup_dns_error_continues(self):
        cfg = self.write_cfg(("a", "b"))

        def factory(c):
            self.seen.append(c)
            if c.label == "a":
                raise DNSError("cannot resolve")
            return FakeDNSClient()
        status, _ = self.run_main(["-c", cfg, "cleanup"],
                                  client_factory=factory)
        self.assertEqual(status, 1)
        self.assertEqual([c.label for c in self.seen], ["a", "b"])

    def test_rdata_bad_files(self):
        bad = os.path.join(self.dir, "notacert.pem")
        with open(bad, "w") as f:
            f.write("not a certificate\n")
        for path in (os.path.join(self.dir, "missing.pem"), bad):
            err = io.StringIO()
            orig = sys.stderr
            sys.stderr = err
            try:
                status, _ = self.run_main(["rdata", path, "3", "1", "1"])
            finally:
                sys.stderr = orig
            self.assertEqual(status, 1)
            self.assertEqual(len(err.getvalue().strip().splitlines()), 1)

    def test_cleanup_all_labels_exit_aggregation(self):
        cfg = self.write_cfg(("a", "b"))
        results = []

        def fake_run(c, client, fetch, opts, out, now=None):
            results.append((c.label, opts.verbose, opts.dry_run))
            return codes[c.label]
        orig = cli.run_cleanup
        cli.run_cleanup = fake_run
        self.addCleanup(setattr, cli, "run_cleanup", orig)
        for codes, want in (({"a": 2, "b": 0}, 2), ({"a": 1, "b": 2}, 1),
                            ({"a": 0, "b": 0}, 0), ({"a": 2, "b": 1}, 1)):
            del results[:]
            del self.seen[:]
            status, _ = self.run_main(["-c", cfg, "-v", "cleanup",
                                       "--dry-run"])
            self.assertEqual(status, want)
            self.assertEqual([r[0] for r in results], ["a", "b"])
            self.assertEqual(len(self.seen), 2)
            self.assertTrue(results[0][1] and results[0][2])

    def test_cleanup_keyfile_error_continues(self):
        cfg = self.write_cfg(("a", "b"))

        def factory(c):
            self.seen.append(c)
            if c.label == "a":
                raise KeyFileError("bad key")
            return FakeDNSClient()
        status, _ = self.run_main(["-c", cfg, "cleanup"],
                                  client_factory=factory)
        self.assertEqual(status, 1)
        self.assertEqual([c.label for c in self.seen], ["a", "b"])

    def test_cleanup_selected_label_and_unknown(self):
        cfg = self.write_cfg(("a", "b"))
        orig = cli.run_cleanup
        cli.run_cleanup = lambda *a, **k: 0
        self.addCleanup(setattr, cli, "run_cleanup", orig)
        status, _ = self.run_main(["-c", cfg, "cleanup", "b"])
        self.assertEqual(status, 0)
        self.assertEqual([c.label for c in self.seen], ["b"])
        status, _ = self.run_main(["-c", cfg, "cleanup", "b", "zz"])
        self.assertEqual(status, 1)

    def _exit_code(self, func, argv):
        err = io.StringIO()
        orig = sys.stderr
        sys.stderr = err
        try:
            with self.assertRaises(SystemExit) as cm:
                func(argv)
        finally:
            sys.stderr = orig
        return cm.exception.code, err.getvalue()

    def test_usage_error_exits_1(self):
        for argv in (["cleanup", "--bogus"], ["publish"], ["frobnicate"],
                     []):
            with self.subTest(argv=argv):
                code, err = self._exit_code(cli.main, argv)
                self.assertEqual(code, 1)
                self.assertIn("usage:", err)
                self.assertIn("error:", err)

    def test_tlsa_rdata_usage_error_unchanged(self):
        code, err = self._exit_code(cli.process_arguments, ["x"])
        self.assertEqual(code, 2)
        self.assertIn("usage: tlsa_rdata", err)

    def test_verbose_before_or_after_subcommand(self):
        cfg = self.write_cfg()
        seen = []

        def fake_run(c, client, fetch, opts, out, now=None):
            seen.append(opts.verbose)
            return 0
        orig = cli.run_cleanup
        cli.run_cleanup = fake_run
        self.addCleanup(setattr, cli, "run_cleanup", orig)
        for argv, want in ((["-c", cfg, "-v", "cleanup"], True),
                           (["-c", cfg, "cleanup", "-v"], True),
                           (["-c", cfg, "-v", "cleanup", "--verbose"], True),
                           (["-c", cfg, "cleanup"], False)):
            with self.subTest(argv=argv):
                del seen[:]
                status, _ = self.run_main(argv)
                self.assertEqual(status, 0)
                self.assertEqual(seen, [want])

    def test_publish_accepts_verbose(self):
        cfg = self.write_cfg()
        status, out = self.run_main(["-c", cfg, "publish", "www", "-v",
                                     "--no-wait"])
        self.assertEqual(status, 0, out)

    def test_python_m_entry(self):
        proc = subprocess.run([sys.executable, "-B", "-m", "daneutils",
                               "--version"], cwd=ROOT, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,
                              universal_newlines=True)
        self.assertIn("0.1.0", proc.stdout)
