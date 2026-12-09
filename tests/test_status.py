import unittest

from dkly_ip.reputation import _dnsbl_summary, build_reputation
from dkly_ip.status import (
    STATUS_CLEAN,
    STATUS_RISK,
    STATUS_WARN,
    assess_ip,
    compute_risk_score,
    detect_egress_change,
    format_bar_summary,
    format_tray_tooltip,
)


CLEAR_AI = [{"name": name, "status": STATUS_CLEAN} for name in ("Claude", "ChatGPT", "Gemini")]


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
        evidence = build_reputation(info, dnsbl=_dnsbl_summary(5))
        env = {"tz_match": True}
        res = assess_ip(info, env, evidence, CLEAR_AI)
        self.assertEqual(res["level"], STATUS_CLEAN)
        self.assertEqual(res["headline"], "极度纯净 · 家宽住宅")
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["risk_flags"], [])
        self.assertEqual(res["warn_flags"], [])
        self.assertEqual(res, compute_risk_score(info, env, evidence, CLEAR_AI))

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
        self.assertEqual(res["headline"], "注意 · 机房托管")
        self.assertEqual(res["warn_flags"], ["机房托管"])
        self.assertEqual(res["score"], 30)

    def test_aws_false_negative_is_yellow_at_30_points_on_main_card_and_report(self):
        info = {"ip": "52.198.73.11", "asn": 16509, "org": "Amazon.com, Inc.", "cc": "JP",
                "conn_type": None, "sec": {"hosting": False}}
        local = assess_ip(info)
        verified = compute_risk_score(info, {"tz_match": True},
                                      build_reputation(info, dnsbl=_dnsbl_summary(5)), CLEAR_AI)
        self.assertEqual(local, verified)
        self.assertEqual((local["score"], local["level"]), (30, STATUS_WARN))
        self.assertEqual(local["headline"], "注意 · 机房托管")
        self.assertIn("云机房 IDC (+30)", local["reasons"])

    def test_clean_residential_and_isp_keywords_get_green(self):
        comcast = {"ip": "73.162.0.1", "org": "Comcast Cable Communications, LLC",
                   "conn_type": "unknown", "sec": {"hosting": False}}
        res = assess_ip(comcast)
        self.assertEqual((res["score"], res["level"], res["label"]),
                         (0, STATUS_CLEAN, "极度纯净"))

        tor = {"ip": "185.220.101.1", "org": "Stiftung Erneuerbare Freiheit",
               "hostname": "tor-exit-1.for-privacy.net", "sec": {"hosting": True}}
        tor_res = assess_ip(tor)
        self.assertEqual(tor_res["level"], STATUS_RISK)
        self.assertGreaterEqual(tor_res["score"], 75)

    def test_unknown_line_and_minor_business_environment_graded_differently(self):
        unknown = assess_ip({"ip": "8.8.8.8"})
        self.assertEqual((unknown["score"], unknown["level"], unknown["label"]),
                         (15, STATUS_CLEAN, "较纯净"))
        business = assess_ip({"ip": "8.8.8.8", "conn_type": "business"}, {"tz_match": False})
        self.assertEqual((business["score"], business["level"], business["label"]),
                         (20, STATUS_CLEAN, "较纯净"))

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
        self.assertEqual(res["warn_flags"], ["机房托管"])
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
                "sec": {"vpn": True, "proxy": True}}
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

        new_info = {"ip": "198.51.100.9", "cc": "DE", "sec": {"vpn": True, "proxy": True}}
        change = detect_egress_change(prev, new_info, assess_ip(new_info))
        self.assertIsNotNone(change)
        self.assertTrue(change["changed_ip"])
        self.assertTrue(change["became_risk"])
        self.assertIn("203.0.113.10", change["message"])
        self.assertIn("198.51.100.9", change["message"])
