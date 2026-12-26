import base64
import unittest

import dns.name

from daneutils.tsigkey import KeyFileError, parse_keyfile

SECRET = bytes(range(32))
B64 = base64.b64encode(SECRET).decode()


class TsigKeyTests(unittest.TestCase):

    def test_session_key_format(self):
        text = ('key "local-ddns" {\n\talgorithm hmac-sha256;\n'
                '\tsecret "%s";\n};\n' % B64)
        key = parse_keyfile(text)
        self.assertEqual(key.name, dns.name.from_text("local-ddns."))
        self.assertEqual(key.algorithm, dns.name.from_text("hmac-sha256."))
        self.assertEqual(key.secret, SECRET)

    def test_comments_and_unquoted_name(self):
        text = ('# comment\n// another\n/* multi\nline */\n'
                'key   mykey {  algorithm hmac-sha512 ;\n'
                ' secret  "%s" ; } ;\n' % B64)
        key = parse_keyfile(text)
        self.assertEqual(key.name, dns.name.from_text("mykey."))
        self.assertEqual(key.algorithm, dns.name.from_text("hmac-sha512."))

    def test_multiple_keys_need_name(self):
        text = ('key "a" { algorithm hmac-sha256; secret "%s"; };\n'
                'key "b" { algorithm hmac-sha384; secret "%s"; };\n'
                % (B64, B64))
        with self.assertRaises(KeyFileError) as cm:
            parse_keyfile(text)
        self.assertIn("a", str(cm.exception))
        self.assertIn("b", str(cm.exception))
        key = parse_keyfile(text, "b")
        self.assertEqual(key.name, dns.name.from_text("b."))
        self.assertEqual(key.algorithm, dns.name.from_text("hmac-sha384."))
        with self.assertRaises(KeyFileError):
            parse_keyfile(text, "c")

    def test_secret_with_slashes_and_plus(self):
        secret = bytes([0xfb, 0xff, 0xbf, 0xff, 0xff, 0xfe, 0x3f, 0x3f])
        b64 = base64.b64encode(secret).decode()
        self.assertIn("/", b64)
        self.assertIn("+", b64)
        text = 'key "k" { algorithm hmac-sha256; secret "%s"; };' % b64
        self.assertEqual(parse_keyfile(text).secret, secret)

    def test_bad_key_name(self):
        text = 'key "k" { algorithm hmac-sha256; secret "%s"; };' % B64
        with self.assertRaises(KeyFileError):
            parse_keyfile(text, "a" * 70)
        bad = 'key "%s" { algorithm hmac-sha256; secret "%s"; };' % ("a" * 70, B64)
        with self.assertRaises(KeyFileError):
            parse_keyfile(bad)

    def test_unknown_algorithm(self):
        text = 'key "a" { algorithm hmac-foo; secret "%s"; };' % B64
        with self.assertRaises(KeyFileError):
            parse_keyfile(text)

    def test_syntax_error_reports_line_not_content(self):
        text = ('key "k" {\n\talgorithm hmac-sha256;\n'
                '\tsecret "%s;\n};\n' % B64)
        with self.assertRaises(KeyFileError) as cm:
            parse_keyfile(text)
        msg = str(cm.exception)
        self.assertIn("line 3", msg)
        for i in range(len(B64) - 3):
            self.assertNotIn(B64[i:i + 4], msg)

    def test_no_key(self):
        with self.assertRaises(KeyFileError):
            parse_keyfile("# nothing here\n")


if __name__ == "__main__":
    unittest.main()
