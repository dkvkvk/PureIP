import unittest

from dkly_ip.status import (
    STATUS_CLEAN,
    STATUS_RISK,
    STATUS_WARN,
    assess_ip,
    detect_egress_change,
    format_bar_summary,
    format_tray_tooltip,
)


class StatusTests(unittest.TestCase):
    def test_assess_clean_residential_ip(self):
        info = {
            "ip": "203.0.113.10",
            "cc": "JP",
            "city": "Tokyo",
            "conn_type": "isp",
            "bogon": False,
            "sec": {"vpn": False, "proxy": False, "tor": False, "hosting": False},
        }
        res = assess_ip(info)
        self.assertEqual(res["level"], STATUS_CLEAN)
        self.assertEqual(res["headline"], "出口纯净 · 家庭/ISP")
        self.assertEqual(res["risk_flags"], [])
        self.assertEqual(res["warn_flags"], [])

    def test_assess_warn_hosting_only(self):
        info = {
            "ip": "1.1.1.1",
            "cc": "AU",
            "city": "Brisbane",
            "conn_type": "hosting",
            "bogon": False,
            "sec": {"vpn": False, "proxy": False, "tor": False, "hosting": True, "relay": False},
        }
        res = assess_ip(info)
        self.assertEqual(res["level"], STATUS_WARN)
        self.assertEqual(res["headline"], "注意 · 托管")
        self.assertEqual(res["warn_flags"], ["托管"])

    def test_assess_risk_overrides_warn(self):
        info = {
            "ip": "198.51.100.7",
            "cc": "US",
            "bogon": False,
            "sec": {"vpn": True, "proxy": True, "tor": False, "hosting": True, "threat": True},
        }
        res = assess_ip(info)
        self.assertEqual(res["level"], STATUS_RISK)
        self.assertEqual(res["risk_flags"], ["VPN", "代理", "威胁"])
        self.assertEqual(res["warn_flags"], ["托管"])
        self.assertIn("VPN", res["headline"])
        self.assertIn("代理", res["headline"])

    def test_assess_bogon_and_invalid(self):
        bogon = assess_ip({"ip": "192.168.1.1", "bogon": True})
        self.assertEqual(bogon["level"], STATUS_WARN)
        self.assertIn("私有", bogon["headline"])

        broken = assess_ip(None)
        self.assertEqual(broken["level"], STATUS_RISK)

    def test_bar_summary_and_tray_tooltip(self):
        info = {"ip": "198.51.100.7", "cc": "SG", "city": "Singapore",
                "sec": {"vpn": True, "proxy": False}}
        assessment = assess_ip(info)
        summary = format_bar_summary(info, assessment)
        self.assertIn("SG", summary)
        self.assertIn("198.51.100.7", summary)
        self.assertIn("VPN", summary)

        tip = format_tray_tooltip(info, assessment)
        self.assertLessEqual(len(tip), 127)
        self.assertIn("198.51.100.7", tip)
        self.assertIn("存在风险", tip)

    def test_detect_egress_change(self):
        prev = {"ip": "203.0.113.10", "cc": "US", "level": STATUS_CLEAN}
        same_info = {"ip": "203.0.113.10", "cc": "US", "sec": {}}
        self.assertIsNone(detect_egress_change(prev, same_info, assess_ip(same_info)))
        self.assertIsNone(detect_egress_change(None, same_info, assess_ip(same_info)))

        new_info = {"ip": "198.51.100.9", "cc": "DE", "sec": {"vpn": True}}
        change = detect_egress_change(prev, new_info, assess_ip(new_info))
        self.assertIsNotNone(change)
        self.assertTrue(change["changed_ip"])
        self.assertTrue(change["became_risk"])
        self.assertIn("203.0.113.10", change["message"])
        self.assertIn("198.51.100.9", change["message"])
