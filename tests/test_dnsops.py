import unittest

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.tsig

from daneutils.dnsops import (RRsetView, TLSARecord, build_add, build_delete,
                              format_rrset)
from daneutils.tlsa import TLSAType

ZONE = dns.name.from_text("example.com.")
OWNER = dns.name.from_text("_443._tcp.www.example.com.")
R1 = TLSARecord(3, 1, 1, bytes.fromhex("AB" * 32))
R2 = TLSARecord(3, 1, 1, bytes.fromhex("cd" * 32))
R3 = TLSARecord(3, 1, 1, bytes.fromhex("ef" * 32))
KEY = dns.tsig.Key("k.", b"0123456789abcdef", "hmac-sha256")


def _flatten(section):
    """dnspython may use one rrset per record; collect all the records"""
    return {TLSARecord.from_rdata(r) for rrset in section for r in rrset}


class RecordTests(unittest.TestCase):

    def test_record_roundtrip(self):
        self.assertEqual(TLSARecord.from_rdata(R1.to_rdata()), R1)
        self.assertEqual(R1.text(), "3 1 1 " + "ab" * 32)
        self.assertEqual(R1.tlsatype, TLSAType(3, 1, 1))


class BuildTests(unittest.TestCase):

    def test_build_add(self):
        msg = build_add(ZONE, OWNER, 300, [R1, R2], KEY)
        self.assertEqual(msg.prerequisite, [])
        for rrset in msg.update:
            self.assertEqual(rrset.name, OWNER)
            self.assertEqual(rrset.ttl, 300)
            self.assertEqual(rrset.rdtype, dns.rdatatype.TLSA)
            self.assertEqual(rrset.rdclass, dns.rdataclass.IN)
        self.assertEqual(_flatten(msg.update), {R1, R2})
        self.assertTrue(msg.keyname is not None)
        self.assertEqual(msg.keyname, KEY.name)
        self.assertIsNone(build_add(ZONE, OWNER, 300, [R1], None).keyname)

    def test_build_delete(self):
        expected = RRsetView(300, [R1, R2, R3])
        msg = build_delete(ZONE, OWNER, [R2], expected, KEY)
        for rrset in list(msg.prerequisite) + list(msg.update):
            self.assertEqual(rrset.ttl, 0)
        for pre in msg.prerequisite:
            self.assertEqual(pre.name, OWNER)
            self.assertEqual(pre.rdclass, dns.rdataclass.IN)
            self.assertEqual(pre.rdtype, dns.rdatatype.TLSA)
        self.assertEqual(_flatten(msg.prerequisite), {R1, R2, R3})
        for upd in msg.update:
            self.assertEqual(upd.deleting, dns.rdataclass.NONE)
            self.assertEqual(upd.rdtype, dns.rdatatype.TLSA)
        self.assertEqual(_flatten(msg.update), {R2})
        self.assertEqual(msg.keyname, KEY.name)

    def test_build_delete_refuses_all(self):
        expected = RRsetView(300, [R1, R2])
        with self.assertRaises(ValueError):
            build_delete(ZONE, OWNER, [R1, R2], expected, None)
        with self.assertRaises(ValueError):
            build_delete(ZONE, OWNER, [], expected, None)


class FormatTests(unittest.TestCase):

    def test_format_rrset(self):
        view = RRsetView(300, [R1, R2])
        self.assertTrue(view.exists)
        self.assertEqual(
            format_rrset(OWNER, view),
            ["_443._tcp.www.example.com. 300 IN TLSA 3 1 1 " + "ab" * 32,
             "_443._tcp.www.example.com. 300 IN TLSA 3 1 1 " + "cd" * 32])
        empty = RRsetView(None, [])
        self.assertFalse(empty.exists)
        self.assertEqual(format_rrset(OWNER, empty),
                         ["_443._tcp.www.example.com.: no TLSA records"])


if __name__ == "__main__":
    unittest.main()
