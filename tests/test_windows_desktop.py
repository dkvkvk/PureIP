import json
import os
import sys
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from dkly_ip import config, win_hotkey
from dkly_ip.ui.main_window import App


@unittest.skipUnless(sys.platform == "win32", "需要真实 Windows 桌面")
class WindowsDesktopTests(unittest.TestCase):
    def setUp(self):
        profile = tempfile.TemporaryDirectory()
        self.addCleanup(profile.cleanup)
        env = patch.dict(os.environ, {"APPDATA": profile.name})
        env.start()
        self.addCleanup(env.stop)
        self.path = Path(config.config_path())

    def start_app(self):
        root = tk.Tk()
        self.addCleanup(self.destroy, root)
        app = App(root)
        self.addCleanup(app.stop_global_hotkey)
        root.update()
        return app

    @staticmethod
    def destroy(root):
        try:
            root.destroy()
        except tk.TclError:
            pass

    @staticmethod
    def find_widget(parent, widget_type, text=None):
        for child in parent.winfo_children():
            if isinstance(child, widget_type) and (text is None or child.cget("text") == text):
                return child
            match = WindowsDesktopTests.find_widget(child, widget_type, text)
            if match is not None:
                return match
        return None

    def test_windows_legacy_key_migration_settings_save_and_restart(self):
        key = "fake-legacy-key"
        self.path.parent.mkdir()
        self.path.write_text(json.dumps({
            "api_key": key, "clipboard_hint": False, "global_hotkey": False,
        }), encoding="utf-8")
        app = self.start_app()
        app.open_settings()
        dialog = app._dialogs["设置"]
        self.assertEqual(self.find_widget(dialog, tk.Entry).get(), key)
        self.find_widget(dialog, tk.Button, "保存").invoke()
        raw = self.path.read_text(encoding="utf-8")
        self.assertIn("api_key_dpapi", json.loads(raw))
        self.assertNotIn("api_key", json.loads(raw))
        self.assertNotIn(key, raw)
        app.quit()

        restarted = self.start_app()
        restarted.open_settings()
        self.assertEqual(self.find_widget(restarted._dialogs["设置"], tk.Entry).get(), key)
        restarted.quit()
        self.assertFalse((self.path.parent / "error.log").exists())

    def test_windows_hotkey_settings_apply_immediately_and_quit_releases_registration(self):
        config.save_config({"clipboard_hint": False})
        app = self.start_app()
        competitor = win_hotkey.GlobalHotkey(lambda: None)
        self.addCleanup(competitor.stop)
        self.assertFalse(competitor.start(), "应用应当占用默认快捷键")

        app.collapse(True)
        api, thread_id = app._hotkey._message_queue
        self.assertTrue(api.post(thread_id, win_hotkey.WM_HOTKEY, win_hotkey.HOTKEY_ID, 0))
        deadline = time.monotonic() + 3
        while app.collapsed and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.02)
        self.assertFalse(app.collapsed)
        self.assertTrue(app.body.winfo_ismapped())

        for enabled in (False, True):
            app.open_settings()
            dialog = app._dialogs["设置"]
            toggle = self.find_widget(dialog, tk.Checkbutton, "全局快捷键唤出 (Ctrl+Alt+I)")
            toggle.invoke()
            self.find_widget(dialog, tk.Button, "保存").invoke()
            self.assertIs(config.load_config()["global_hotkey"], enabled)
            self.assertEqual(competitor.start(), not enabled)
            competitor.stop()

        app.quit()
        self.assertFalse(app._hotkey._thread.is_alive())
        self.assertTrue(competitor.start(), "退出后应立即释放快捷键")
        conflicting = self.start_app()
        self.assertIn("全局快捷键 Ctrl+Alt+I 已被占用", conflicting.status.cget("text"))
        conflicting.quit()
        self.assertFalse((self.path.parent / "error.log").exists())

    def test_status_badges_collapsed_summary_and_monitor_settings(self):
        config.save_config({"clipboard_hint": False, "global_hotkey": False})
        app = self.start_app()

        clean_info = {
            "ip": "203.0.113.8", "type": "IPv4", "cc": "JP", "country": "Japan",
            "city": "Tokyo", "conn_type": "isp", "source": "keyless",
            "sec": {"vpn": False, "proxy": False, "tor": False, "hosting": False},
        }
        app._render({"kind": "ip", "query": "", "data": clean_info, "self_check": True})
        self.assertEqual(app.card_badge.level, "clean")
        self.assertEqual(app.bar_badge.level, "clean")
        self.assertIn("出口纯净", app.verdict_label.cget("text"))

        app.collapse(True)
        app.root.update()
        self.assertTrue(app.orb_frame.winfo_ismapped())
        self.assertEqual(app.orb_icon.level, "clean")
        self.assertIn("JP", app.title_label.cget("text"))
        self.assertIn("203.0.113.8", app.title_label.cget("text"))

        app.collapse(False)
        app.root.update()
        self.assertFalse(app.orb_frame.winfo_ismapped())
        self.assertTrue(app.body.winfo_ismapped())

        app.cycle_theme()
        self.assertEqual(app.theme_id, "snow")
        self.assertEqual(config.load_config()["theme"], "snow")

        app.open_guide()
        guide = app._dialogs["PureIP 新手引导"]
        for _ in range(4):
            self.find_widget(guide, tk.Button, "下一步 →").invoke()
        self.find_widget(guide, tk.Button, "开始使用").invoke()
        self.assertTrue(config.load_config()["onboarding_done"])

        warn_info = dict(clean_info, ip="1.1.1.1", cc="AU", conn_type="hosting",
                         sec={"vpn": False, "proxy": False, "tor": False, "hosting": True})
        app._render({"kind": "ip", "query": "", "data": warn_info, "self_check": True})
        self.assertEqual(app.card_badge.level, "warn")
        self.assertEqual(app.bar_badge.level, "warn")

        risk_info = dict(clean_info, ip="198.51.100.5", cc="US",
                         sec={"vpn": True, "proxy": False, "tor": False, "hosting": True})
        app._render({"kind": "ip", "query": "", "data": risk_info, "self_check": True})
        self.assertEqual(app.card_badge.level, "risk")
        self.assertEqual(app.bar_badge.level, "risk")
        self.assertIn("VPN", app.verdict_label.cget("text"))
        self.assertIn("出口已变更", app.status.cget("text"))

        app.open_settings()
        dialog = app._dialogs["设置"]
        self.find_widget(dialog, tk.Radiobutton, "5 分钟").invoke()
        self.find_widget(dialog, tk.Button, "保存").invoke()
        self.assertEqual(config.load_config()["monitor_interval"], 300)
        self.assertIsNotNone(app._monitor_job)
        app.quit()
        self.assertIsNone(app._monitor_job)
        self.assertFalse((self.path.parent / "error.log").exists())
