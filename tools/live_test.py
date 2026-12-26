#!/usr/bin/env python3
"""
Live end-to-end test of daneutils against a real BIND primary.

WARNING: this sends real RFC 2136 updates. It adds and deletes TLSA records
at _<port>._tcp.<label>.<zone>, a name that must not already have TLSA
records (the script aborts if it does, and touches nothing). Use a throwaway
label.

Run from a checkout:

    PYTHONPATH=. tools/live_test.py --zone example.com \\
        --server 192.0.2.53 --tsig-keyfile /path/to/key

It generates three self-signed certificates in a temporary directory and
serves one of them from a local TLS server on 127.0.0.1:<port>.
"""

import argparse
import io
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

import dns.name
import dns.rdatatype
import dns.update
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from daneutils import EXIT_ERROR, EXIT_OK, EXIT_UNCONFIRMED
from daneutils.cli import main
from daneutils.dnsops import DNSError, DnspythonClient
from daneutils.tlsa import get_rdata
from daneutils.tsigkey import KeyFileError, load_keyfile

DAY = timedelta(days=1)


class StepFailed(Exception):
    """A scenario step did not give the expected result"""


# ---- certificate generation (copied from tests/certutil.py) ----

def make_cert(cn: str, not_before: datetime,
              not_after: datetime) -> Tuple[x509.Certificate, object]:
    """Return (cert, key): a self-signed EC certificate"""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
            .sign(key, hashes.SHA256()))
    return cert, key


def write_pem(path: str, cert: x509.Certificate) -> str:
    with open(path, "wb") as fobj:
        fobj.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


def write_key(path: str, key) -> str:
    with open(path, "wb") as fobj:
        fobj.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    os.chmod(path, 0o600)
    return path


# ---- local TLS server ----

class TLSServer:
    """Complete TLS handshakes on 127.0.0.1:port until stopped"""

    def __init__(self, port: int, certfile: str, keyfile: str):
        self.port = port
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        self.sock = None  # type: Optional[socket.socket]
        self.thread = None  # type: Optional[threading.Thread]
        self.running = False

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        sock.listen(5)
        sock.settimeout(0.2)
        self.sock = sock
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(5)
                with self.ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    def stop(self) -> None:
        self.running = False
        if self.thread is not None:
            self.thread.join(5)
            self.thread = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None


# ---- the scenario ----

class LiveTest:

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.zone = dns.name.from_text(args.zone)
        self.host = "%s.%s" % (args.label, args.zone.rstrip("."))
        self.owner = dns.name.from_text(
            "_%d._tcp.%s." % (args.port, self.host))
        self.tmp = ""
        self.cfgpath = ""
        self.client = None  # type: Optional[DnspythonClient]
        self.server = None  # type: Optional[TLSServer]
        self.certs = {}  # type: dict
        self.owner_clean_at_start = False
        self.n = 0

    # -- helpers --

    def say(self, text: str) -> None:
        print(text, flush=True)

    def passed(self, desc: str) -> None:
        self.n += 1
        self.say("PASS  step %d: %s" % (self.n, desc))

    def fail(self, desc: str, detail: str = "") -> None:
        self.n += 1
        self.say("FAIL  step %d: %s" % (self.n, desc))
        if detail:
            self.say(detail)
        raise StepFailed(desc)

    def run(self, argv: List[str]) -> Tuple[int, str, str]:
        """Run daneutils main in-process; return (exit, stdout, stderr)"""
        out = io.StringIO()
        err = io.StringIO()
        old_err = sys.stderr
        sys.stderr = err
        try:
            rc = main(["-c", self.cfgpath] + argv, out=out)
        finally:
            sys.stderr = old_err
        return rc, out.getvalue(), err.getvalue()

    def cmd_text(self, argv: List[str]) -> str:
        return "daneutils " + " ".join(argv)

    def expect(self, desc: str, argv: List[str], codes: Tuple[int, ...],
               show_output: bool = False) -> str:
        """Run a command; fail unless the exit code is acceptable"""
        rc, out, err = self.run(argv)
        shown = False
        if show_output and (out or err):
            self.say("  --- output of: %s (exit %d)" % (self.cmd_text(argv),
                                                        rc))
            for line in (out + err).splitlines():
                self.say("  | " + line)
            shown = True
        if rc not in codes:
            self.fail("%s (exit %d, wanted %s)"
                      % (desc, rc, "/".join(str(c) for c in codes)),
                      "" if shown else "\n".join(
                          "  | " + ln for ln in (out + err).splitlines()))
        return out

    def rrset(self) -> List[str]:
        view = self.client.get_tlsa(self.owner)
        return sorted(rec.text() for rec in view.records)

    def rdata(self, name: str, spec: str = "3 1 1") -> str:
        usage, sel, mtype = (int(x) for x in spec.split())
        text = get_rdata(self.certs[name], usage, sel, mtype)
        return text.lower()

    def check_rrset(self, desc: str, want: List[str]) -> None:
        try:
            have = self.rrset()
        except DNSError as exc:
            self.fail("%s: cannot read RRset: %s" % (desc, exc))
        want = sorted(want)
        if have != want:
            self.fail("%s: RRset mismatch" % desc,
                      "  wanted:\n%s\n  have:\n%s" % (
                          "\n".join("    " + w for w in want),
                          "\n".join("    " + h for h in have)))
        self.passed("%s (%d record(s))" % (desc, len(want)))

    # -- setup --

    def setup(self) -> None:
        args = self.args
        key = None
        if args.tsig_keyfile:
            key = load_keyfile(args.tsig_keyfile, args.tsig_keyname)
        self.client = DnspythonClient(args.server, key)

        # Step 1: the owner must be empty. Nothing is touched otherwise.
        view = self.client.get_tlsa(self.owner)
        if view.exists:
            self.fail("owner %s already has TLSA records; refusing to "
                      "run (nothing was touched)" % self.owner,
                      "\n".join("  " + rec.text() for rec in view.records))
        self.owner_clean_at_start = True
        self.passed("owner %s has no TLSA records" % self.owner)

        # Step 2: certificates and config
        self.tmp = tempfile.mkdtemp(prefix="daneutils-live-")
        now = datetime.now(timezone.utc)
        specs = {
            "A": (now - 60 * DAY, now - 30 * DAY),    # expired
            "B": (now - 10 * DAY, now + 60 * DAY),    # in date
            "C": (now - 1 * DAY, now + 90 * DAY),     # newest, in date
        }
        for name, (nb, na) in specs.items():
            cert, ckey = make_cert("%s-%s" % (self.host, name), nb, na)
            self.certs[name] = write_pem(
                os.path.join(self.tmp, "cert-%s.pem" % name), cert)
            write_key(os.path.join(self.tmp, "key-%s.pem" % name), ckey)
        lines = ["[%s]" % args.label,
                 "host = %s" % self.host,
                 "port = %d" % args.port,
                 "zone = %s" % args.zone,
                 "server = %s" % args.server,
                 "params = 3 1 1",
                 "ttl = 300",
                 "certs = %s" % os.path.join(self.tmp, "cert*.pem"),
                 "connect_address = 127.0.0.1"]
        if args.tsig_keyfile:
            lines.append("tsig_keyfile = %s"
                         % os.path.abspath(args.tsig_keyfile))
        if args.tsig_keyname:
            lines.append("tsig_keyname = %s" % args.tsig_keyname)
        self.cfgpath = os.path.join(self.tmp, "daneutils.conf")
        with open(self.cfgpath, "w") as fobj:
            fobj.write("\n".join(lines) + "\n")
        self.passed("generated certs A (expired), B (in date), C (newest) "
                    "and config in %s" % self.tmp)

    # -- scenario --

    def scenario(self) -> None:
        label = self.args.label
        b, c, a = self.rdata("B"), self.rdata("C"), self.rdata("A")

        # Step 3
        self.expect("publish B --no-wait",
                    ["publish", label, "--cert", self.certs["B"],
                     "--no-wait"], (EXIT_OK,))
        self.passed("publish --cert B --no-wait")
        self.expect("publish C with propagation",
                          ["publish", label, "--cert", self.certs["C"]],
                          (EXIT_OK, EXIT_UNCONFIRMED), show_output=True)
        self.passed("publish --cert C (propagation; see output above for "
                    "any unconfirmed name servers)")
        self.check_rrset("RRset is {B, C}", [b, c])

        # Step 4
        self.server = TLSServer(self.args.port, self.certs["C"],
                                os.path.join(self.tmp, "key-C.pem"))
        self.server.start()
        self.passed("local TLS server on 127.0.0.1:%d serving C"
                    % self.args.port)
        out = self.expect("cleanup", ["cleanup", label], (EXIT_OK,))
        if out.strip():
            self.fail("cleanup printed output but nothing was due",
                      out)
        self.passed("cleanup: exit 0, no output")

        # Step 5
        self.expect("publish A --no-wait",
                    ["publish", label, "--cert", self.certs["A"],
                     "--no-wait"], (EXIT_OK,))
        self.check_rrset("publish A gives {A, B, C}", [a, b, c])
        out = self.expect("cleanup --dry-run",
                          ["cleanup", "--dry-run", label], (EXIT_OK,))
        _, sep, tail = out.partition("Would delete:")
        tail = tail.lower()
        if not sep or a not in tail or b in tail or c in tail:
            self.fail("cleanup --dry-run should say 'Would delete' A only",
                      out)
        self.check_rrset("cleanup --dry-run said 'Would delete' A and left "
                         "the RRset unchanged", [a, b, c])
        self.expect("cleanup", ["cleanup", label], (EXIT_OK,))
        self.check_rrset("cleanup removed A, RRset is {B, C}", [b, c])

        # Step 6
        extra = self.rdata("C", "3 0 1")
        self.expect("publish C with params 3 0 1",
                    ["publish", label, "--cert", self.certs["C"],
                     "-o", "params=3 0 1", "--no-wait"], (EXIT_OK,))
        self.check_rrset("publish added a 3 0 1 record", [b, c, extra])
        out = self.expect("cleanup", ["cleanup", label], (EXIT_OK,))
        if ("kept (not managed): " + extra not in out.lower()
                or "Deleted" in out):
            self.fail("cleanup should report the 3 0 1 record and keep it",
                      out)
        self.check_rrset("cleanup reported the 3 0 1 record and kept it",
                         [b, c, extra])
        self.expect("cleanup --delete-unlisted",
                    ["cleanup", "--delete-unlisted", label], (EXIT_OK,))
        self.check_rrset("cleanup --delete-unlisted removed the 3 0 1 "
                         "record", [b, c])

        # Step 7
        self.server.stop()
        self.server = None
        rc, out, err = self.run(["cleanup", label])
        if rc != EXIT_ERROR:
            self.fail("cleanup with the server stopped should exit 1 "
                      "(got %d)" % rc, out + err)
        if "127.0.0.1:%d" % self.args.port not in out + err:
            self.fail("cleanup with the server stopped exited 1 but not "
                      "because of the fetch failure", out + err)
        self.check_rrset("cleanup with the server stopped: exit 1 (fetch "
                         "failure), RRset "
                         "unchanged", [b, c])

    # -- teardown --

    def teardown(self) -> bool:
        """Clean up; return False if DNS records may have been left behind"""
        if self.server is not None:
            self.server.stop()
            self.server = None
        if not self.owner_clean_at_start:
            self.say("teardown: owner %s was not confirmed empty at start; "
                     "NOT touching any DNS records" % self.owner)
            good = True
        else:
            good = self._delete_all()
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.say("teardown: removed temp dir %s" % self.tmp)
        return good

    def _delete_all(self) -> bool:
        self.say("teardown: deleting the TLSA RRset at %s" % self.owner)
        try:
            msg = dns.update.UpdateMessage(self.zone)
            if self.client.key is not None:
                msg.use_tsig(self.client.key)
            msg.delete(self.owner, dns.rdatatype.TLSA)
            self.client.send_update(msg)
            view = self.client.get_tlsa(self.owner)
        except (DNSError, OSError) as exc:
            self.n += 1
            self.say("FAIL  step %d: teardown (%s); remove TLSA records at "
                     "%s by hand" % (self.n, exc, self.owner))
            return False
        self.n += 1
        if view.exists:
            self.say("FAIL  step %d: teardown: records remain at %s; remove "
                     "them by hand:" % (self.n, self.owner))
            for rec in view.records:
                self.say("  " + rec.text())
            return False
        self.say("PASS  step %d: teardown: %s has no TLSA records"
                 % (self.n, self.owner))
        return True


def process_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Live end-to-end test of daneutils against a real BIND "
                    "primary. WARNING: sends real DNS updates (adds and "
                    "deletes TLSA records at _PORT._tcp.LABEL.ZONE, which "
                    "must have none to start with).")
    parser.add_argument("--zone", required=True,
                        help="zone to update, e.g. example.com")
    parser.add_argument("--server", required=True,
                        help="primary server address, e.g. 192.0.2.53")
    parser.add_argument("--tsig-keyfile", metavar="FILE",
                        help="BIND-style TSIG key file")
    parser.add_argument("--tsig-keyname", metavar="NAME",
                        help="key name within the key file")
    parser.add_argument("--label", default="daneutils-test",
                        help="host label under the zone (default: "
                             "%(default)s)")
    parser.add_argument("--port", type=int, default=44333,
                        help="TLS port, also used for the local test server "
                             "(default: %(default)s)")
    return parser.parse_args(argv)


def run_live(args: argparse.Namespace) -> int:
    test = LiveTest(args)
    ok = False
    try:
        test.setup()
        test.scenario()
        ok = True
    except StepFailed:
        pass
    except Exception as exc:
        print("FAIL  unexpected error: %s: %s" % (type(exc).__name__, exc),
              flush=True)
    finally:
        teardown_ok = test.teardown()
    ok = ok and teardown_ok
    print("RESULT: %s" % ("all steps passed" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run_live(process_arguments()))
