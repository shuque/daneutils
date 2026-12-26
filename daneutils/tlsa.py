"""
Generate DNS TLSA record data from a given X.509 certificate and
parameters.
Author: Shumon Huque <shuque@gmail.com>
"""

import hashlib
from typing import NamedTuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class TLSAType(NamedTuple):
    """TLSA usage, selector and matching type"""
    usage: int
    selector: int
    mtype: int

    def __str__(self):
        return "%d %d %d" % (self.usage, self.selector, self.mtype)


def compute_hash(func, string):
    """compute hash of string using given hash function"""

    hashfunc = func()
    hashfunc.update(string)
    return hashfunc.hexdigest()


def certfile_to_certobj(filename):
    """convert PEM cert file to cryptography X509 Certificate object

    If the file holds more than one certificate (e.g. a chain), the
    first one is used.
    """

    with open(filename, 'rb') as certfile:
        return x509.load_pem_x509_certificate(certfile.read())


def selector_data(cert, selector):
    """return the data a TLSA selector refers to, in DER form"""

    if selector == 0:
        return cert.public_bytes(serialization.Encoding.DER)
    if selector == 1:
        return cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    raise ValueError("selector type %d not recognized" % selector)


def association_data(cert, selector, mtype):
    """return TLSA certificate association data as bytes"""

    data = selector_data(cert, selector)
    if mtype == 0:
        return data
    if mtype == 1:
        return hashlib.sha256(data).digest()
    if mtype == 2:
        return hashlib.sha512(data).digest()
    raise ValueError("matching type %d not recognized" % mtype)


def get_certdata(certobj, sel):
    """given selector, return certificate data in binary (DER) form"""

    return selector_data(certobj, sel)


def get_hexdata(certfile, selector, matchtype):
    """given matchtype, return hex of certdata or its hash"""

    certobj = certfile_to_certobj(certfile)
    return association_data(certobj, selector, matchtype).hex()


def get_rdata(certfile, cusage, selector, matchtype):
    """return presentation format TLSA rdata"""

    hexdata = get_hexdata(certfile, selector, matchtype)
    return "{} {} {} {}".format(cusage, selector, matchtype, hexdata)
