"""Test certificate factory (test-only)."""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

DAY = timedelta(days=1)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def make_key(kind: str):
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError("unknown key kind %r" % kind)


def make_cert(cn: str, key_kind: str = "ec",
              issuer: Optional[Tuple[x509.Certificate, object]] = None,
              not_before: Optional[datetime] = None,
              not_after: Optional[datetime] = None,
              is_ca: bool = False,
              key=None) -> Tuple[x509.Certificate, object]:
    """Return (cert, key). Self-signed when issuer is None."""
    if key is None:
        key = make_key(key_kind)
    now = now_utc()
    if not_before is None:
        not_before = now - DAY
    if not_after is None:
        not_after = now + 60 * DAY
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    if issuer is None:
        issuer_name, signing_key = name, key
    else:
        issuer_name, signing_key = issuer[0].subject, issuer[1]
    builder = (x509.CertificateBuilder()
               .subject_name(name)
               .issuer_name(issuer_name)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(not_before)
               .not_valid_after(not_after)
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None),
                              critical=True))
    algo = None if isinstance(signing_key, ed25519.Ed25519PrivateKey) \
        else hashes.SHA256()
    return builder.sign(signing_key, algo), key


def write_pem(path: str, *certs: x509.Certificate) -> str:
    with open(path, "wb") as f:
        for cert in certs:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    return path
