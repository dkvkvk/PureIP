import csv
import io
import unittest

from dkly_ip.export import bulk_rows_to_csv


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
