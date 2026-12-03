import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from dkly_ip.api import ApiError
from dkly_ip.selftest import selftest


class SelftestTests(unittest.TestCase):
    @patch("dkly_ip.selftest.load_config", return_value={})
    @patch("dkly_ip.selftest.lookup_ip", return_value={"ip": "203.0.113.15"})
    def test_all_success_returns_zero(self, lookup, load_config):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(selftest(["203.0.113.15"]), 0)
        self.assertIn("1 项成功，0 项失败", output.getvalue())

    @patch("dkly_ip.selftest.load_config", return_value={})
    @patch("dkly_ip.selftest.lookup_ip", side_effect=[
        ApiError("请求超时", "TIMEOUT"), {"ip": "203.0.113.16"},
    ])
    def test_reports_failures_and_continues(self, lookup, load_config):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(selftest(["203.0.113.15", "203.0.113.16"]), 1)
        self.assertEqual(lookup.call_count, 2)
        self.assertIn("ERROR [TIMEOUT]", output.getvalue())
        self.assertIn("1 项成功，1 项失败", output.getvalue())
