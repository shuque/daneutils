"""
Generate DNS TLSA record data from a given X.509 certificate and
parameters.
Author: Shumon Huque <shuque@gmail.com>
"""

import hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization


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


def get_certdata(certobj, sel):
    """given selector, return certificate data in binary (DER) form"""

    if sel == 0:
        certdata = certobj.public_bytes(serialization.Encoding.DER)
    elif sel == 1:
        certdata = certobj.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    else:
        raise ValueError("selector type %d not recognized" % sel)
    return certdata


def get_hexdata(certfile, selector, matchtype):
    """given matchtype, return hex of certdata or its hash"""

    certobj = certfile_to_certobj(certfile)
    certdata = get_certdata(certobj, selector)

    if matchtype == 0:
        hexdata = certdata.hex()
    elif matchtype == 1:
        hexdata = compute_hash(hashlib.sha256, certdata)
    elif matchtype == 2:
        hexdata = compute_hash(hashlib.sha512, certdata)
    else:
        raise ValueError("matching type %d not recognized" % matchtype)
    return hexdata


def get_rdata(certfile, cusage, selector, matchtype):
    """return presentation format TLSA rdata"""

    hexdata = get_hexdata(certfile, selector, matchtype)
    return "{} {} {} {}".format(cusage, selector, matchtype, hexdata)
