import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dkly_ip import config


class ConfigTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"APPDATA": temp.name})
        env.start()
        self.addCleanup(env.stop)
        self.path = Path(config.config_path())

    def test_missing_files(self):
        self.assertEqual(config.load_config(), {})
        self.assertEqual(config.load_history(), [])

    def test_legacy_config_with_bom(self):
        self.path.parent.mkdir()
        self.path.write_text('{"topmost": false, "geometry": "470x400+20+30"}',
                             encoding="utf-8-sig")
        self.assertFalse(config.load_config()["topmost"])

    def test_scalar_and_damaged_json(self):
        self.path.parent.mkdir()
        for text in ("[]", "{"):
            with self.subTest(text=text):
                self.path.write_text(text, encoding="utf-8")
                self.assertEqual(config.load_config(), {})

    def test_round_trip(self):
        config.save_config({"custom_field": "中文"})
        config.save_history([{"query": "2001:db8::1", "kind": "ip"}])
        self.assertEqual(config.load_config(), {"custom_field": "中文"})
        self.assertEqual(config.load_history(), [{"query": "2001:db8::1", "kind": "ip"}])

    def test_failed_replace_keeps_previous_file_and_removes_temp_file(self):
        config.save_config({"topmost": True})
        with patch("dkly_ip.config.os.replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                config.save_config({"topmost": False})
        self.assertEqual(config.load_config(), {"topmost": True})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_history_deduplication_latest_first_and_limit(self):
        items = []
        for n in range(55):
            items = config.add_history(items, "192.0.2.%d" % n, "ip", "")
        self.assertEqual(len(items), 50)
        self.assertEqual(items[0]["query"], "192.0.2.54")
        self.assertEqual(items[-1]["query"], "192.0.2.5")
        items = config.add_history(items, "192.0.2.5", "ip", "updated")
        self.assertEqual(items[0]["summary"], "updated")
        self.assertEqual(len(items), 50)
        self.assertEqual(config.add_history(items, " ", "ip", ""), items)

    def test_filter_history_matches_query_and_summary_in_order(self):
        items = [
            {"query": "Example.COM", "summary": "A:192.0.2.15"},
            {"query": "192.0.2.15", "summary": "Example Network"},
            {"query": "2001:db8::1"},
        ]
        self.assertEqual(config.filter_history(items, "  EXAmple  "), items[:2])
        self.assertEqual(config.filter_history(items, "DB8"), items[2:])

    def test_filter_history_handles_empty_filter_and_no_match(self):
        items = [{"query": "8.8.8.8", "summary": None}]
        self.assertEqual(config.filter_history(items, " \t"), items)
        self.assertEqual(config.filter_history(items, "unknown"), [])
        self.assertEqual(config.filter_history([], "unknown"), [])
