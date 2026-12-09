import io
import socket
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from dkly_ip import env_check
from dkly_ip.status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN


class EnvCheckTests(unittest.TestCase):
    def test_environment_timezone_and_locale_checks(self):
        jp_info = {"ip": "203.0.113.10", "cc": "JP", "tz_offset": 9 * 3600}
        env_mismatch = env_check.check_environment(
            jp_info, local_offset=8 * 3600, sys_locale="zh-CN"
        )
        self.assertFalse(env_mismatch["tz_match"])
        self.assertTrue(env_mismatch["locale_warn"])
        self.assertIn("不一致", env_mismatch["tz_detail"])

        env_match = env_check.check_environment(
            jp_info, local_offset=9 * 3600, sys_locale="en-US"
        )
        self.assertTrue(env_match["tz_match"])
        self.assertFalse(env_match["locale_warn"])

        env_unknown = env_check.check_environment(
            {"ip": "203.0.113.10", "cc": "US"}, local_offset=8 * 3600, sys_locale="en-US"
        )
        self.assertIsNone(env_unknown["tz_match"])

    def test_compute_risk_score_levels(self):
        clean = env_check.compute_risk_score(
            {"ip": "203.0.113.1", "conn_type": "isp", "sec": {}},
            {"tz_match": True, "locale_warn": False},
        )
        self.assertEqual(clean["score"], 0)
        self.assertEqual(clean["level"], STATUS_CLEAN)

        hosting = env_check.compute_risk_score(
            {"ip": "1.1.1.1", "conn_type": "hosting", "sec": {"hosting": True}},
            {"tz_match": False, "locale_warn": True},
        )
        self.assertEqual(hosting["score"], 35)
        self.assertEqual(hosting["level"], STATUS_WARN)

        risky = env_check.compute_risk_score(
            {"ip": "198.51.100.9", "sec": {"vpn": True, "proxy": True, "threat": True}},
        )
        self.assertEqual(risky["score"], 100)
        self.assertEqual(risky["level"], STATUS_RISK)

    def test_probe_service_handles_ok_403_451_and_timeout(self):
        class FakeResp(io.BytesIO):
            status = 204

        with patch("urllib.request.urlopen", return_value=FakeResp(b"")):
            ok = env_check.probe_service("Google", "https://example.test")
            self.assertEqual(ok["status"], STATUS_CLEAN)
            self.assertIn("可用", ok["summary"])

        with patch("urllib.request.urlopen",
                   side_effect=HTTPError("https://example.test", 403, "Forbidden", None, io.BytesIO(b""))):
            cf = env_check.probe_service("Claude", "https://example.test")
            self.assertEqual(cf["status"], STATUS_WARN)
            self.assertIn("403", cf["summary"])

        with patch("urllib.request.urlopen",
                   side_effect=HTTPError("https://example.test", 451, "Unavailable", None, io.BytesIO(b""))):
            blocked = env_check.probe_service("Claude", "https://example.test")
            self.assertEqual(blocked["status"], STATUS_RISK)
            self.assertIn("451", blocked["summary"])

        with patch("urllib.request.urlopen", side_effect=URLError(socket.timeout("timeout"))):
            timed_out = env_check.probe_service("GitHub", "https://example.test")
            self.assertEqual(timed_out["status"], STATUS_RISK)
            self.assertEqual(timed_out["summary"], "连接超时")
