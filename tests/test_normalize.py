import unittest

from dkly_ip.normalize import norm_keyed, norm_keyless
from fixture_data import fixture


class NormalizeTests(unittest.TestCase):
    def test_keyless_response(self):
        info = norm_keyless(fixture("keyless"))
        self.assertEqual(info["source"], "keyless")
        self.assertEqual(info["cc"], "EX")
        self.assertEqual(info["asn"], 64496)
        self.assertTrue(info["sec"]["proxy"])

    def test_keyed_response(self):
        info = norm_keyed(fixture("keyed"))
        self.assertEqual(info["type"], "IPv6")
        self.assertEqual(info["cc"], "EX")
        self.assertEqual(info["tz_offset"], 19800)
        self.assertFalse(info["in_eu"])
        self.assertTrue(info["sec"]["tor"])

    def test_missing_fields_and_null_security(self):
        for normalize in (norm_keyless, norm_keyed):
            with self.subTest(normalize=normalize):
                self.assertIsNone(normalize({})["ip"])
                self.assertIsNone(normalize({"security": None})["sec"]["vpn"])

    def test_bogon(self):
        self.assertTrue(norm_keyless({"bogon": True})["bogon"])
        self.assertTrue(norm_keyed({"security": {"is_bogon": True}})["bogon"])
