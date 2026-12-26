"""Fetch the certificate a TLS service is serving right now."""

import socket
import ssl
from typing import Callable, Dict, Optional

from cryptography import x509


class FetchError(Exception):
    pass


def _fetch_tls(host: str, port: int, connect_address: str,
               timeout: float) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((connect_address, port),
                                      timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:  # includes socket.timeout
        raise FetchError("%s:%d: %s" % (connect_address, port, exc)) from exc
    if not der:
        raise FetchError("%s:%d: no certificate presented"
                         % (connect_address, port))
    return der


FETCHERS = {"tls": _fetch_tls}  # type: Dict[str, Callable[[str, int, str, float], bytes]]


def fetch_served_cert(host: str, port: int,
                      connect_address: Optional[str] = None,
                      protocol: str = "tls",
                      timeout: float = 10.0) -> x509.Certificate:
    fetcher = FETCHERS.get(protocol)
    if fetcher is None:
        raise FetchError("unsupported protocol %r" % protocol)
    der = fetcher(host, port, connect_address or host, timeout)
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise FetchError("%s:%d: unparseable certificate: %s"
                         % (host, port, exc)) from exc
