import unittest

from dkly_ip.validate import clipboard_candidate, extract_ips, is_ip, looks_like_host, parse_bulk_input


class ValidateTests(unittest.TestCase):
    def test_ip(self):
        for text in ("192.0.2.1", "2001:db8::1"):
            with self.subTest(text=text):
                self.assertTrue(is_ip(text))
        for text in (" 192.0.2.1 ", "256.1.1.1", ""):
            with self.subTest(text=text):
                self.assertFalse(is_ip(text))

    def test_host(self):
        self.assertTrue(looks_like_host("github.com"))
        self.assertTrue(looks_like_host("localhost"))
        self.assertFalse(looks_like_host("https://github.com/"))
        self.assertFalse(looks_like_host("a" * 254 + ".test"))
        self.assertFalse(looks_like_host("abc"))

    def test_clipboard_accepts_ipv4_ipv6_and_hosts(self):
        for candidate in ("8.8.8.8", "2001:db8::1", "github.com", "localhost"):
            with self.subTest(candidate=candidate):
                self.assertEqual(clipboard_candidate("  " + candidate + " \t"), candidate)

    def test_clipboard_extracts_url_hostname(self):
        self.assertEqual(clipboard_candidate("https://Example.com:8443/path?q=test"),
                         "example.com")
        self.assertEqual(clipboard_candidate("http://[2001:db8::1]:443/path"), "2001:db8::1")
        self.assertIsNone(clipboard_candidate("http://[2001:db8::1"))

    def test_clipboard_only_uses_first_word(self):
        self.assertEqual(clipboard_candidate("\n github.com\n8.8.8.8"), "github.com")
        self.assertIsNone(clipboard_candidate("invalid\n8.8.8.8"))

    def test_clipboard_rejects_empty_or_overlong_host(self):
        for text in ("", " \n\t", "a" * 249 + ".test", "https://" + "a" * 249 + ".test/"):
            with self.subTest(text=text):
                self.assertIsNone(clipboard_candidate(text))

    def test_bulk_input_partitions_deduplicated_tokens_in_order(self):
        valid, invalid = parse_bulk_input(" 2001:db8::1, bad\n192.0.2.1; bad;2001:db8::1  nope ")
        self.assertEqual(valid, ["2001:db8::1", "192.0.2.1"])
        self.assertEqual(invalid, ["bad", "nope"])

    def test_bulk_parser_keeps_all_addresses_for_limit_validation(self):
        addresses = ["192.0.2.%d" % n for n in range(1, 12)]
        self.assertEqual(parse_bulk_input(" ".join(addresses)), (addresses, []))
        self.assertEqual(parse_bulk_input(" \n"), ([], []))

    def test_extract_ips_from_mixed_nginx_logs(self):
        text = (
            '192.0.2.10 - - [01/Dec/2026:12:34:56 +0000] "GET / HTTP/1.1" 200 42\n'
            'upstream=http://[2001:db8::1]:443/ peer=198.51.100.5:8080, '
            'forwarded=2001:0DB8:0:0:0:0:0:1, 2001:db8:0:1:0:0:0:2\n'
            'duplicate=192.0.2.10 invalid=999.1.1.1, 1.2.3.4.5, 1.2.3.4:443:5, ab::12345 '
            'mapped=[::ffff:203.0.113.9]:80 and loopback ::1.'
        )
        self.assertEqual(extract_ips(text), [
            "192.0.2.10", "2001:db8::1", "198.51.100.5", "2001:db8:0:1:0:0:0:2",
            "::ffff:203.0.113.9", "::1",
        ])

    def test_extract_ips_keeps_all_addresses_for_limit_validation(self):
        addresses = ["192.0.2.%d" % n for n in range(1, 12)]
        self.assertEqual(extract_ips(" | ".join(addresses)), addresses)

    def test_extract_ips_after_non_hexadecimal_prefixes(self):
        self.assertEqual(extract_ips(
            "IP:1.2.3.4 host:8.8.8.8 client:192.0.2.1 addr:2001:db8::1 "
            "peer:[2001:db8::2]:443 remote:198.51.100.5:8080 mapped:::ffff:203.0.113.9"
        ), ["1.2.3.4", "8.8.8.8", "192.0.2.1", "2001:db8::1",
            "2001:db8::2", "198.51.100.5", "::ffff:203.0.113.9"])

    def test_extract_ips_rejects_invalid_prefixed_tokens_and_hex_suffixes(self):
        self.assertEqual(extract_ips(
            "IP:999.1.1.1 host:1.2.3.4.5 client:1.2.3.4:443:5 addr:ab::12345 "
            "ab:1.2.3.4 ab::1.2.3.4"
        ), ["ab::1.2.3.4"])
