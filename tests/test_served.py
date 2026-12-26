import os
import shutil
import socket
import ssl
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat)

from daneutils.served import FetchError, fetch_served_cert
from tests.certutil import make_cert


class TlsServer:
    def __init__(self, cert, key):
        self.tmp = tempfile.mkdtemp()
        certf = os.path.join(self.tmp, "c.pem")
        keyf = os.path.join(self.tmp, "k.pem")
        with open(certf, "wb") as f:
            f.write(cert.public_bytes(Encoding.PEM))
        with open(keyf, "wb") as f:
            f.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                      NoEncryption()))
        self.sni = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certf, keyf)
        self.ctx.sni_callback = self._sni
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _sni(self, sslsock, name, ctx):
        self.sni.append(name)

    def _run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(5)
            try:
                with self.ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                conn.close()

    def close(self):
        self.stop.set()
        self.thread.join(5)
        self.sock.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class ServedTest(unittest.TestCase):
    def test_fetch_returns_served_leaf(self):
        cert, key = make_cert("www.example.com")
        srv = TlsServer(cert, key)
        self.addCleanup(srv.close)
        got = fetch_served_cert("www.example.com", srv.port,
                                connect_address="127.0.0.1", timeout=5)
        self.assertEqual(got.public_bytes(Encoding.DER),
                         cert.public_bytes(Encoding.DER))
        self.assertEqual(srv.sni, ["www.example.com"])

    def test_connection_refused(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(FetchError):
            fetch_served_cert("www.example.com", port,
                              connect_address="127.0.0.1", timeout=5)

    def test_not_tls(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def run():
            conn, _ = srv.accept()
            conn.sendall(b"220 hello\r\n")
            conn.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()

        def cleanup():
            t.join(5)
            srv.close()
        self.addCleanup(cleanup)
        with self.assertRaises(FetchError):
            fetch_served_cert("www.example.com", port,
                              connect_address="127.0.0.1", timeout=5)

    def test_unknown_protocol(self):
        with self.assertRaises(FetchError):
            fetch_served_cert("www.example.com", 25, protocol="smtp")


if __name__ == "__main__":
    unittest.main()
