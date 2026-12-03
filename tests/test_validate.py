import unittest

from dkly_ip.validate import is_ip, looks_like_host, parse_bulk_input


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

    def test_bulk_input_partitions_deduplicated_tokens_in_order(self):
        valid, invalid = parse_bulk_input(" 2001:db8::1, bad\n192.0.2.1; bad;2001:db8::1  nope ")
        self.assertEqual(valid, ["2001:db8::1", "192.0.2.1"])
        self.assertEqual(invalid, ["bad", "nope"])

    def test_bulk_parser_keeps_all_addresses_for_limit_validation(self):
        addresses = ["192.0.2.%d" % n for n in range(1, 12)]
        self.assertEqual(parse_bulk_input(" ".join(addresses)), (addresses, []))
        self.assertEqual(parse_bulk_input(" \n"), ([], []))
