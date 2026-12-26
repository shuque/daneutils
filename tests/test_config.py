import os
import tempfile
import unittest

import dns.name

from daneutils.config import ConfigError, load_config, parse_params
from daneutils.tlsa import TLSAType

SPEC = """\
[DEFAULT]
server = 127.0.0.1
tsig_keyfile = /run/named/session.key

[www]
host = www.example.com
port = 443
zone = example.com
ttl = 7200
params = 3 1 1
certs = /etc/letsencrypt/archive/www.example.com/cert*.pem
cacerts = /etc/letsencrypt/archive/www.example.com/chain*.pem
max_deletions = 3
"""

BASE = {
    "host": "www.example.com",
    "zone": "example.com",
    "server": "127.0.0.1",
    "params": "3 1 1",
    "certs": "/tmp/x/*.pem",
}


def section(name="www", **kw):
    d = dict(BASE)
    d.update(kw)
    d = {k: v for k, v in d.items() if v is not None}
    return "[%s]\n" % name + "".join("%s = %s\n" % kv for kv in d.items())


class ConfigTest(unittest.TestCase):
    def load(self, text, overrides=None):
        fd, path = tempfile.mkstemp(suffix=".conf")
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return load_config(path, overrides)

    def test_spec_example_parses(self):
        cfgs = self.load(SPEC)
        self.assertEqual(list(cfgs), ["www"])
        c = cfgs["www"]
        self.assertEqual(c.owner,
                         dns.name.from_text("_443._tcp.www.example.com."))
        self.assertEqual(c.params, [TLSAType(3, 1, 1)])
        self.assertEqual(c.ttl, 7200)
        self.assertEqual(c.server, "127.0.0.1")
        self.assertEqual(c.connect_address, "www.example.com")
        self.assertEqual(c.max_deletions, 3)
        self.assertEqual(c.stale_after, 24)

    def test_parse_params(self):
        self.assertEqual(parse_params("3 1 1 2 1 1"),
                         [TLSAType(3, 1, 1), TLSAType(2, 1, 1)])
        self.assertEqual(parse_params("3 1 1 3 1 1"), [TLSAType(3, 1, 1)])
        for bad in ("3 1", "4 1 1", "3 2 1", "3 1 3", "a b c", ""):
            with self.assertRaises(ConfigError, msg=bad):
                parse_params(bad)

    def test_unknown_key_rejected(self):
        with self.assertRaises(ConfigError) as cm:
            self.load(section(paramz="3 1 1"))
        self.assertIn("paramz", str(cm.exception))
        with self.assertRaises(ConfigError):
            self.load("[DEFAULT]\nparamz = 3 1 1\n" + section())

    def test_missing_required(self):
        for key in ("host", "zone", "server", "params", "certs"):
            with self.assertRaises(ConfigError, msg=key):
                self.load(section(**{key: None}))

    def test_cacerts_required_for_ca_usage(self):
        with self.assertRaises(ConfigError):
            self.load(section(params="2 1 1"))
        c = self.load(section(params="2 1 1", cacerts="/tmp/c/*.pem"))
        self.assertEqual(c["www"].cacerts, ["/tmp/c/*.pem"])

    def test_owner_outside_zone(self):
        with self.assertRaises(ConfigError):
            self.load(section(zone="example.net"))

    def test_overrides_apply_to_all_sections(self):
        text = section("a") + section("b", host="b.example.com")
        cfgs = self.load(text, {"max_deletions": "10",
                                "server": "192.0.2.1",
                                "params": "3 0 1"})
        for c in cfgs.values():
            self.assertEqual(c.max_deletions, 10)
            self.assertEqual(c.server, "192.0.2.1")
            self.assertEqual(c.params, [TLSAType(3, 0, 1)])
        with self.assertRaises(ConfigError):
            self.load(text, {"bogus": "1"})

    def test_percent_in_glob_ok(self):
        c = self.load(section(certs="/tmp/a%b/*.pem"))
        self.assertEqual(c["www"].certs, ["/tmp/a%b/*.pem"])

    def test_missing_file_and_no_sections(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/daneutils.conf")
        with self.assertRaises(ConfigError):
            self.load("[DEFAULT]\nserver = 127.0.0.1\n")

    def test_bad_values(self):
        for kw in ({"port": "0"}, {"port": "70000"}, {"ttl": "-1"},
                   {"ttl": "x"}, {"protocol": "starttls"}):
            with self.assertRaises(ConfigError, msg=str(kw)):
                self.load(section(**kw))

    def test_list_keys(self):
        c = self.load(section(certs="/a/*.pem /b/*.pem",
                              propagation_skip="ns1.example.com ns2.example.com"))
        self.assertEqual(c["www"].certs, ["/a/*.pem", "/b/*.pem"])
        self.assertEqual(c["www"].propagation_skip,
                         [dns.name.from_text("ns1.example.com."),
                          dns.name.from_text("ns2.example.com.")])


if __name__ == "__main__":
    unittest.main()
