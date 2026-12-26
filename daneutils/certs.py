"""Certificate loading, dates and issuer checks."""

import glob
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import SignatureAlgorithmOID


class CertError(Exception):
    pass


@dataclass(frozen=True)
class CertFile:
    path: str  # os.path.realpath
    cert: x509.Certificate


_PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def cert_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def load_pem_certs(path: str) -> List[x509.Certificate]:
    """Every certificate in the file, in order."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise CertError("cannot read %s: %s" % (path, e))
    blocks = _PEM_RE.findall(data)
    if not blocks:
        raise CertError("no certificate found in %s" % path)
    try:
        return [x509.load_pem_x509_certificate(b + b"\n") for b in blocks]
    except ValueError as e:
        raise CertError("invalid certificate in %s: %s" % (path, e))


def _expand(patterns: List[str]) -> List[str]:
    paths = []
    for pattern in patterns:
        paths.extend(sorted(glob.glob(pattern)))
    if not paths:
        raise CertError("no certificate files match: %s" % ", ".join(patterns))
    return paths


def load_ee_certs(patterns: List[str]) -> List[CertFile]:
    """First certificate of each matching file, de-duplicated by realpath."""
    result = []
    seen = set()
    for path in _expand(patterns):
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        result.append(CertFile(real, load_pem_certs(real)[0]))
    return result


def load_ca_certs(patterns: List[str]) -> List[x509.Certificate]:
    """All certificates in all matching files, de-duplicated by DER."""
    result = []
    seen = set()
    for path in _expand(patterns):
        for cert in load_pem_certs(path):
            der = cert_der(cert)
            if der not in seen:
                seen.add(der)
                result.append(cert)
    return result


def not_before(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def not_after(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def newest(certs: List[CertFile]) -> CertFile:
    if not certs:
        raise CertError("no certificates to choose from")
    return max(certs, key=lambda c: (not_before(c.cert), not_after(c.cert)))


def _has_direct_verify(leaf: x509.Certificate) -> bool:
    """True if this cryptography has verify_directly_issued_by (40+)."""
    return hasattr(leaf, "verify_directly_issued_by")


def issued_by(leaf: x509.Certificate,
              ca: x509.Certificate) -> Optional[bool]:
    """True/False if ca did/did not issue leaf; None if undeterminable."""
    if leaf.issuer != ca.subject:
        return False
    if _has_direct_verify(leaf):
        try:
            leaf.verify_directly_issued_by(ca)
            return True
        except (ValueError, InvalidSignature):
            return False
        except (TypeError, UnsupportedAlgorithm):
            # TypeError: the CA's key type is not supported
            return None
    if leaf.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
        return None
    try:
        pub = ca.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes,
                       padding.PKCS1v15(), leaf.signature_hash_algorithm)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes,
                       ec.ECDSA(leaf.signature_hash_algorithm))
        elif isinstance(pub, (ed25519.Ed25519PublicKey,
                              ed448.Ed448PublicKey)):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes)
        else:
            return None
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, TypeError, ValueError):
        return None
    return True
