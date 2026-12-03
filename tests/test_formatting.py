import unittest

from dkly_ip.formatting import copy_text, dns_lines, format_tz_offset, summarize
from fixture_data import fixture


class FormattingTests(unittest.TestCase):
    def test_dns_record_types_and_truncation(self):
        data = fixture("dns")
        self.assertEqual(dns_lines(data, limit=2), [
            ("A", ["203.0.113.15  (EX Example Network)", "203.0.113.16", "… +1"]),
            ("AAAA", ["2001:db8::15"]),
            ("CNAME", ["target.example.test"]),
            ("MX", ["10 mail.example.test"]),
            ("NS", ["ns.example.test"]),
            ("TXT", ["example text"]),
            ("PTR", ["edge.example.test"]),
        ])
        self.assertEqual(dns_lines({}), [])

    def test_summaries(self):
        self.assertEqual(summarize({"kind": "ip", "data": {"country": "EX", "city": "City"}}),
                         "EX · City")
        self.assertEqual(summarize({"kind": "ip", "data": {}}), "无位置数据")
        self.assertEqual(summarize({"kind": "dns", "data": {
            "records": {"A": [{"ip": "203.0.113.15"}]},
        }}), "A:203.0.113.15")

    def test_copy_text(self):
        self.assertEqual(copy_text({"kind": "error", "error": "timeout"}), "ERROR timeout")
        self.assertIn("A 203.0.113.15", copy_text({"kind": "dns", "data": fixture("dns")}))
        self.assertEqual(copy_text({"kind": "ip", "data": {
            "ip": "203.0.113.15", "type": "IPv4", "country": "EX", "asn": 64496,
        }}), "203.0.113.15 (IPv4)\nEX\nAS64496")

    def test_time_zone_offsets(self):
        for seconds, expected in ((0, "UTC+00:00"), (19800, "UTC+05:30"),
                                  (-25200, "UTC-07:00"), (-1800, "UTC-00:30")):
            with self.subTest(seconds=seconds):
                self.assertEqual(format_tz_offset(seconds), expected)
