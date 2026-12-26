"""
Read TSIG keys from BIND-style key files.
"""

import base64
import binascii
import re
from typing import Dict, List, Optional, Tuple

import dns.exception
import dns.name
import dns.tsig

ALGORITHMS = {
    "hmac-sha256": dns.tsig.HMAC_SHA256,
    "hmac-sha224": dns.tsig.HMAC_SHA224,
    "hmac-sha384": dns.tsig.HMAC_SHA384,
    "hmac-sha512": dns.tsig.HMAC_SHA512,
    "hmac-sha1": dns.tsig.HMAC_SHA1,
    "hmac-md5": dns.tsig.HMAC_MD5,
}

# Whitespace and comments are skipped; quoted strings may contain '/'
# and '#' (base64 secrets do), so they are matched as a unit.
_TOKEN = re.compile(r'''
    (?P<skip>\s+|\#[^\n]*|//[^\n]*|/\*.*?\*/)
  | "(?P<quoted>[^"]*)"
  | (?P<punct>[{};])
  | (?P<word>[^\s{};"]+)
''', re.VERBOSE | re.DOTALL)


class KeyFileError(Exception):
    """Problem reading or parsing a TSIG key file"""


def _tokens(text: str) -> List[str]:
    tokens = []
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            # Report only the line: the text could be part of the secret.
            raise KeyFileError("syntax error in key file at line %d"
                               % (text.count("\n", 0, pos) + 1))
        pos = match.end()
        if match.group("skip") is not None:
            continue
        if match.group("quoted") is not None:
            tokens.append(match.group("quoted"))
        else:
            tokens.append(match.group("punct") or match.group("word"))
    return tokens


def _parse_statements(tokens: List[str]) -> List[Tuple[str, Dict[str, str]]]:
    """Return (name, {statement: value}) for each key statement"""
    keys = []
    idx = 0
    while idx < len(tokens):
        if tokens[idx] != "key" or idx + 2 >= len(tokens) \
                or tokens[idx + 2] != "{":
            raise KeyFileError("expected 'key <name> {' in key file")
        name = tokens[idx + 1]
        idx += 3
        fields = {}  # type: Dict[str, str]
        while idx < len(tokens) and tokens[idx] != "}":
            if idx + 2 >= len(tokens) or tokens[idx + 2] != ";":
                raise KeyFileError("malformed statement in key %s" % name)
            fields[tokens[idx]] = tokens[idx + 1]
            idx += 3
        if idx >= len(tokens):
            raise KeyFileError("unterminated key statement for %s" % name)
        idx += 1  # '}'
        if idx < len(tokens) and tokens[idx] == ";":
            idx += 1
        keys.append((name, fields))
    return keys


def parse_keyfile(text: str, keyname: Optional[str] = None) -> dns.tsig.Key:
    """Parse BIND key statements and return the selected TSIG key"""
    keys = _parse_statements(_tokens(text))
    if not keys:
        raise KeyFileError("no key found in key file")
    if keyname is None:
        if len(keys) > 1:
            raise KeyFileError("key file has several keys (%s); name one"
                               % ", ".join(k[0] for k in keys))
        name, fields = keys[0]
    else:
        try:
            wanted = dns.name.from_text(keyname)
            matches = [(n, f) for n, f in keys
                       if dns.name.from_text(n) == wanted]
        except dns.exception.DNSException as exc:
            raise KeyFileError("invalid key name: %s" % exc)
        if matches:
            name, fields = matches[0]
        else:
            raise KeyFileError("key %s not found in key file (have: %s)"
                               % (keyname, ", ".join(k[0] for k in keys)))
    algname = fields.get("algorithm", "").lower()
    if algname not in ALGORITHMS:
        raise KeyFileError("key %s: unsupported algorithm %r"
                           % (name, fields.get("algorithm")))
    if "secret" not in fields:
        raise KeyFileError("key %s has no secret" % name)
    try:
        base64.b64decode(fields["secret"], validate=True)
        return dns.tsig.Key(name, fields["secret"], ALGORITHMS[algname])
    except (binascii.Error, ValueError, dns.exception.DNSException) as exc:
        raise KeyFileError("key %s: invalid key (%s)" % (name, exc))


def load_keyfile(path: str, keyname: Optional[str] = None) -> dns.tsig.Key:
    """Read a key file and return the selected TSIG key"""
    try:
        with open(path, "r") as keyfile:
            text = keyfile.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise KeyFileError("cannot read key file %s: %s" % (path, exc))
    return parse_keyfile(text, keyname)
