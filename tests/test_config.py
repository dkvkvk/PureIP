import json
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

    @patch.object(config, "_WINDOWS", True)
    def test_windows_saves_encrypted_key_and_reads_it_back(self):
        cfg = {"api_key": "fake-key", "topmost": False}
        with patch.object(config, "protect", return_value="ciphertext") as protect:
            config.save_config(cfg)
            protect.assert_called_once_with("fake-key")
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")),
                         {"api_key_dpapi": "ciphertext", "topmost": False})
        with patch.object(config, "unprotect", return_value="fake-key") as unprotect:
            self.assertEqual(config.load_config(), cfg)
            unprotect.assert_called_once_with("ciphertext")

    @patch.object(config, "_WINDOWS", True)
    def test_windows_migrates_plaintext_key_when_reading_legacy_config(self):
        self.path.parent.mkdir()
        self.path.write_text('{"api_key": "legacy-key", "unknown": 1}', encoding="utf-8-sig")
        with patch.object(config, "protect", return_value="ciphertext") as protect:
            self.assertEqual(config.load_config(), {"api_key": "legacy-key", "unknown": 1})
            protect.assert_called_once_with("legacy-key")
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")),
                         {"api_key_dpapi": "ciphertext", "unknown": 1})

    @patch.object(config, "_WINDOWS", True)
    def test_windows_failed_migration_preserves_legacy_config(self):
        self.path.parent.mkdir()
        legacy = '{"api_key": "legacy-key"}'
        self.path.write_text(legacy, encoding="utf-8")
        with patch.object(config, "protect", side_effect=config.SecretError):
            self.assertEqual(config.load_config(), {"api_key": "legacy-key"})
            with self.assertRaises(config.SecretError):
                config.save_config({"api_key": "replacement"})
        self.assertEqual(self.path.read_text(encoding="utf-8"), legacy)

    @patch.object(config, "_WINDOWS", True)
    def test_windows_decryption_failure_ignores_plaintext_and_clears_key_on_save(self):
        self.path.parent.mkdir()
        self.path.write_text('{"api_key_dpapi": "invalid", "api_key": "old-key", "extra": 2}',
                             encoding="utf-8")
        with patch.object(config, "unprotect", side_effect=config.SecretError):
            cfg = config.load_config()
        self.assertEqual(cfg, {"api_key": "", "extra": 2, config.KEY_DECRYPT_FAILED: True})
        config.save_config(cfg)
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), {"extra": 2})

    @patch.object(config, "_WINDOWS", False)
    def test_non_windows_keeps_plaintext_behavior(self):
        with patch.object(config, "protect") as protect, patch.object(config, "unprotect") as unprotect:
            config.save_config({"api_key": "fake-key"})
            self.assertEqual(config.load_config(), {"api_key": "fake-key"})
            protect.assert_not_called()
            unprotect.assert_not_called()

    def test_global_hotkey_defaults_to_enabled_in_old_config(self):
        self.path.parent.mkdir()
        self.path.write_text('{"topmost": false}', encoding="utf-8")
        self.assertTrue(config.global_hotkey_enabled(config.load_config()))
        config.save_config({"global_hotkey": False})
        self.assertFalse(config.global_hotkey_enabled(config.load_config()))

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

    def test_monitor_and_tray_defaults_and_validation(self):
        self.assertTrue(config.auto_check_self_enabled({}))
        self.assertTrue(config.auto_shrink_orb_enabled({}))
        self.assertFalse(config.auto_shrink_orb_enabled({"auto_shrink_orb": False}))
        self.assertTrue(config.alert_on_risk_enabled({}))
        self.assertFalse(config.close_to_tray_enabled({}))
        self.assertEqual(config.monitor_interval_seconds({}), 0)
        self.assertEqual(config.monitor_interval_seconds({"monitor_interval": 300}), 300)
        self.assertEqual(config.monitor_interval_seconds({"monitor_interval": 999}), 0)
        self.assertEqual(config.monitor_interval_seconds({"monitor_interval": True}), 0)
        self.assertEqual(config.theme_name({}), "midnight")
        self.assertEqual(config.theme_name({"theme": "snow"}), "snow")
        self.assertEqual(config.theme_name({"theme": "unknown"}), "midnight")
        self.assertFalse(config.onboarding_done({}))
        self.assertTrue(config.onboarding_done({"onboarding_done": True}))

    def test_migrates_legacy_config_directory_automatically(self):
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "dkly-ip-terminal"
            legacy.mkdir()
            (legacy / "config.json").write_text('{"topmost": false, "theme": "snow"}', encoding="utf-8")
            (legacy / "history.json").write_text('[{"query": "1.1.1.1"}]', encoding="utf-8")
            with patch.dict(os.environ, {"APPDATA": tmp}):
                loaded = config.load_config()
                hist = config.load_history()
                self.assertEqual(loaded["theme"], "snow")
                self.assertEqual(hist[0]["query"], "1.1.1.1")
                self.assertTrue((Path(tmp) / "PureIP" / "config.json").is_file())
