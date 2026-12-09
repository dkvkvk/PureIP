import csv
import io
import unittest

from dkly_ip.export import bulk_rows_to_csv, export_blocklist, scan_rows_to_csv


class ExportTests(unittest.TestCase):
    def test_csv_columns_quotes_and_security_flags(self):
        info = {
            "cc": "TW", "country": "台湾", "region": "台北", "city": "台北市", "asn": 64496,
            "org": 'Example, "Network"\n第二行', "route": "203.0.113.0/24", "conn_type": "isp",
            "sec": {"vpn": True, "proxy": False, "tor": None},
        }
        csv_text = bulk_rows_to_csv([("203.0.113.15", info, None)], [])
        self.assertEqual(list(csv.reader(io.StringIO(csv_text))), [
            ["IP", "国家代码", "国家", "地区", "城市", "ASN", "组织", "网段", "连接类型",
             "VPN", "代理", "Tor", "托管", "错误"],
            ["203.0.113.15", "TW", "台湾", "台北", "台北市", "64496", info["org"],
             "203.0.113.0/24", "isp", "是", "否", "", "", ""],
        ])

    def test_csv_includes_failed_queries_and_invalid_inputs(self):
        csv_text = bulk_rows_to_csv([("2001:db8::1", None, "查询超时")], ["invalid"])
        self.assertEqual(list(csv.reader(io.StringIO(csv_text)))[1:], [
            ["2001:db8::1"] + [""] * 12 + ["查询超时"],
            ["invalid"] + [""] * 12 + ["不是合法 IP"],
        ])

    def test_scan_rows_to_csv(self):
        entries = [{
            "ip": "185.220.101.1",
            "count": 9,
            "score": 75,
            "level": "risk",
            "label": "高风险",
            "reasons": ["命中 Tor (+50)"],
            "error": None,
            "info": {
                "cc": "DE", "country": "Germany", "city": "Berlin",
                "asn": 205100, "org": "F3 Netze", "route": "185.220.101.0/24",
                "sec": {"tor": True, "hosting": True},
            },
        }]
        rows = list(csv.reader(io.StringIO(scan_rows_to_csv(entries, ["bad-ip"]))))
        self.assertEqual(rows[0][:5], ["IP", "出现次数", "风险分", "风险等级", "结论"])
        self.assertEqual(rows[1][:6], ["185.220.101.1", "9", "75", "高风险", "高风险", "DE"])
        self.assertEqual(rows[2][0], "bad-ip")
        self.assertEqual(rows[2][-1], "不是合法 IP")

    def test_export_blocklist_formats_and_sanitizes(self):
        entries = [
            {"ip": "185.220.101.1"},
            {"ip": "2001:0db8::1"},
            {"ip": "185.220.101.1"},
            {"ip": "1.2.3.4; rm -rf /"},
        ]
        self.assertEqual(export_blocklist(entries, "plain"), "185.220.101.1\n2001:db8::1")
        nginx = export_blocklist(entries, "nginx")
        self.assertIn("deny 185.220.101.1;", nginx)
        self.assertIn("deny 2001:db8::1;", nginx)
        self.assertNotIn("rm -rf", nginx)

        ipt = export_blocklist(entries, "iptables")
        self.assertIn("iptables -A INPUT -s 185.220.101.1 -j DROP", ipt)
        self.assertIn("ip6tables -A INPUT -s 2001:db8::1 -j DROP", ipt)

        netsh = export_blocklist(entries, "netsh")
        self.assertIn('remoteip=185.220.101.1', netsh)
        self.assertIn('remoteip=2001:db8::1', netsh)

