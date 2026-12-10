import json
import os
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from dkly_ip import config, win_hotkey
from dkly_ip.env_check import check_environment
from dkly_ip.reputation import _dnsbl_summary, build_reputation
from dkly_ip.status import STATUS_CLEAN, assess_ip
from dkly_ip.updater import RELEASES_PAGE, UpdateCancelled, UpdateDestinationError
from dkly_ip.ui.main_window import App
from dkly_ip.ui.theme import THEMES


UPDATE = {"current": "2.7.0", "latest": "2.8.0", "has_update": True, "notes": "offline fixture",
          "html_url": RELEASES_PAGE + "/tag/v2.8.0", "download_url": RELEASES_PAGE + "/download/v2.8.0/PureIP.exe"}


@unittest.skipUnless(sys.platform == "win32", "需要真实 Windows 桌面")
class WindowsDesktopTests(unittest.TestCase):
    def setUp(self):
        guard = patch("dkly_ip.ui.main_window.BrowserMonitor.configure")
        guard.start()
        self.addCleanup(guard.stop)
        network = patch("urllib.request.urlopen", side_effect=AssertionError("Desktop tests must remain offline"))
        network.start()
        self.addCleanup(network.stop)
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

    def wait_for(self, root, predicate):
        deadline = time.monotonic() + 3
        while not predicate() and time.monotonic() < deadline:
            root.update()
            time.sleep(0.01)
        self.assertTrue(predicate())

    @staticmethod
    def labels(parent):
        for child in parent.winfo_children():
            if isinstance(child, tk.Label):
                yield child.cget("text")
            yield from WindowsDesktopTests.labels(child)

    @staticmethod
    def startup_check_now(app):
        after = app.root.after

        def accelerate(ms, callback, *args):
            return after(0 if callback == app._check_update_silently else ms, callback, *args)

        with patch.object(app.root, "after", side_effect=accelerate):
            app.handle_launch([], initial=True)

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

    @patch.object(win_hotkey, "VIRTUAL_KEY", 0x87)  # F24, reserve the user's actual shortcut.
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
            toggle = self.find_widget(dialog, tk.Checkbutton, "全局快捷键 (Ctrl+Alt+I)")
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
        self.assertIn("纯净", app.verdict_label.cget("text"))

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
        for _ in range(5):
            self.find_widget(guide, tk.Button, "下一步 →").invoke()
        self.find_widget(guide, tk.Button, "开始使用").invoke()
        self.assertTrue(config.load_config()["onboarding_done"])

        warn_info = {"ip": "52.198.73.11", "cc": "JP", "asn": 16509, "org": "Amazon.com, Inc.",
                     "sec": {"vpn": False, "proxy": False, "tor": False, "hosting": False}}
        app._render({"kind": "ip", "query": "", "data": warn_info, "self_check": True})
        self.assertEqual(app.card_badge.level, "warn")
        self.assertEqual(app.bar_badge.level, "warn")
        self.assertIn("机房托管", app.verdict_label.cget("text"))
        self.assertGreaterEqual(app._egress["assessment"]["score"], 30)

        risk_info = dict(warn_info, ip="198.51.100.5", cc="US",
                         sec={"vpn": True, "proxy": True, "tor": False, "hosting": True})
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

    def test_diagnostics_scrolls_and_updates_main_badges_with_offline_results(self):
        config.save_config({"global_hotkey": False, "auto_check_self": False, "onboarding_done": True})
        app = self.start_app()
        app.root.tk.call("tk", "scaling", 2.0)
        info = {"ip": "52.198.73.11", "asn": 16509, "org": "Amazon.com, Inc.", "cc": "JP"}
        app._render({"kind": "ip", "query": "", "data": info, "self_check": True})
        self.assertEqual(app.orb_icon.level, "warn")
        evidence = build_reputation(info, dnsbl=_dnsbl_summary(5, ("Spamhaus", "PSBL")))
        env = check_environment(info, local_offset=0, sys_locale="en-US")
        score = assess_ip(info, env, evidence)
        completed = {"risk": score, "reputation": evidence, "env": env, "probes": []}
        with patch("dkly_ip.ui.dialogs.screen_bounds", return_value=(0, 0, 520, 480)), \
                patch("dkly_ip.ui.dialogs.run_full_diagnostics", return_value=completed):
            app.open_diagnostics()
            dialog = app._dialogs["环境体检"]
            copy = self.find_widget(dialog, tk.Button, "复制报告")
            deadline = time.monotonic() + 2
            while str(copy.cget("state")) == "disabled" and time.monotonic() < deadline:
                app.root.update()
                time.sleep(0.02)
            app.root.update()
        self.assertEqual(str(copy.cget("state")), "normal")
        self.assertTrue(copy.winfo_ismapped())
        self.assertLessEqual(dialog.winfo_height(), 460)
        canvas = self.find_widget(dialog, tk.Canvas)
        self.assertLess(canvas.yview()[1], 1.0)
        canvas.yview_moveto(1.0)
        app.root.update()
        self.assertTrue(copy.winfo_ismapped())
        self.assertEqual(app.card_badge.level, "risk")
        self.assertEqual(app.orb_icon.level, "risk")
        self.assertEqual(app._egress["assessment"], score)
        with patch.object(app, "_clipboard") as clipboard:
            copy.invoke()
        self.assertIn("DNSBL：命中 2/5", clipboard.call_args.args[0])
        app.quit()

    def test_manual_web_check_and_tray_whitelist_are_local(self):
        config.save_config({"global_hotkey": False, "auto_check_self": False, "onboarding_done": True})
        app = self.start_app()
        fixture = {"host": "sample.example", "level": "warn", "label": "可疑网页",
                   "headline": "可疑网页", "score": 35, "scheme": "https", "tls_detail": "测试证书",
                   "ip_detail": "测试地址", "reasons": ["测试原因"], "feed_hit": False,
                   "feed_available": True, "skipped": False}
        with patch("dkly_ip.ui.main_window.analyze_url", return_value=fixture) as analyze:
            url = "https://sample.example/path?not-for-history=1"
            app._query_text.set(url)
            app.run_query()
            deadline = time.monotonic() + 2
            while app.busy and time.monotonic() < deadline:
                app.root.update()
                time.sleep(0.02)
            analyze.assert_called_once_with(url)
        self.assertEqual(app.last_result["kind"], "web")
        self.assertEqual(app.card_badge.level, "warn")
        self.assertIn("测试证书", app.dns_box.get("1.0", "end"))
        self.assertEqual(config.load_history(), [])
        self.assertEqual(app._web_recent[0]["host"], "sample.example")
        self.assertNotIn("not-for-history", str(app._web_recent))

        with patch.object(app._tray, "notify") as notify:
            app._web_events.put({"host": "alert.example", "level": "risk", "label": "高危网页",
                                 "score": 100, "alert": True, "time": time.time()})
            deadline = time.monotonic() + 2
            while not notify.called and time.monotonic() < deadline:
                app.root.update()
                time.sleep(0.02)
            notify.assert_called_once()
        self.assertEqual(app._web_last_alert, "alert.example")
        self.assertTrue(app.trust_web_guard_host())
        self.assertEqual(config.load_config()["web_guard_whitelist"], ["alert.example"])
        self.assertIsNone(app._web_last_alert)

        app.open_settings()
        settings = app._dialogs["设置"]
        self.find_widget(settings, tk.Checkbutton, "全浏览器网页安全护盾").invoke()
        self.find_widget(settings, tk.Button, "保存").invoke()
        self.assertIs(config.load_config()["web_guard_enabled"], False)
        self.assertIsNone(app._web_poll)
        app.quit()

    @patch.object(win_hotkey, "VIRTUAL_KEY", 0x87)
    def test_grouped_settings_state_theme_reset_cache_and_high_dpi_footer(self):
        key = "grouped-settings-test-key"
        config.save_config({"api_key": key, "global_hotkey": False, "web_guard_enabled": False,
                            "web_guard_whitelist": ["test.example"], "theme": "midnight",
                            "clipboard_hint": False, "monitor_interval": 300})
        app = self.start_app()
        app.root.tk.call("tk", "scaling", 2.0)
        with patch("dkly_ip.ui.dialogs.screen_bounds", return_value=(0, 0, 520, 430)), \
                patch("dkly_ip.ui.dialogs.is_autostart_enabled", return_value=False):
            app.open_settings()
            dialog = app._dialogs["设置"]
            app.root.update()
            self.assertIn("PureIP 设置 · 当前生效状态", list(self.labels(dialog)))
            summary = next(text for text in self.labels(dialog) if "带 Key 模式" in text)
            for phrase in ("快捷键已关闭", "护盾已暂停", "白名单 1", "开机自启：关"):
                self.assertIn(phrase, summary)
            canvas = self.find_widget(dialog, tk.Canvas)
            self.assertLess(canvas.yview()[1], 1)
            canvas.yview_moveto(1)
            app.root.update()
            self.assertGreater(canvas.yview()[0], 0)
            for name in ("保存", "取消", "恢复默认"):
                action = self.find_widget(dialog, tk.Button, name)
                self.assertTrue(action.winfo_ismapped())
                self.assertLessEqual(action.winfo_rooty() + action.winfo_height(),
                                     dialog.winfo_rooty() + dialog.winfo_height())
                self.assertLessEqual(action.winfo_rootx() + action.winfo_width(),
                                     dialog.winfo_rootx() + dialog.winfo_width())
            canvas.yview_moveto(0)
            cache = self.find_widget(dialog, tk.Button, "清缓存")
            with patch("dkly_ip.ui.dialogs.messagebox.askyesno", side_effect=[False, True]) as confirm, \
                    patch("dkly_ip.ui.dialogs.clear_cache") as clear:
                cache.invoke()
                clear.assert_not_called()
                cache.invoke()
                clear.assert_called_once()
                self.assertEqual(confirm.call_count, 2)
            self.assertTrue(any("已清空" in label for label in self.labels(dialog)))

            self.find_widget(dialog, tk.Radiobutton, THEMES["snow"]["name"]).invoke()
            self.find_widget(dialog, tk.Button, "保存").invoke()
            self.assertEqual(app.theme_id, "snow")
            self.assertEqual(app.root.cget("bg"), THEMES["snow"]["bg"])
            self.assertEqual(config.load_config()["theme"], "snow")

            app.open_settings()
            dialog = app._dialogs["设置"]
            self.find_widget(dialog, tk.Button, "恢复默认").invoke()
            self.assertEqual(self.find_widget(dialog, tk.Entry).get(), key)
            self.assertEqual(config.load_config()["theme"], "snow")
            self.find_widget(dialog, tk.Button, "保存").invoke()
        saved = config.load_config()
        self.assertEqual((saved["theme"], app.theme_id), ("midnight", "midnight"))
        self.assertEqual(saved["monitor_interval"], 0)
        self.assertTrue(saved["clipboard_hint"])
        self.assertTrue(saved["web_guard_enabled"])
        self.assertEqual(saved["api_key"], key)
        self.assertEqual(saved["web_guard_whitelist"], ["test.example"])
        self.assertIn("api_key_dpapi", self.path.read_text(encoding="utf-8"))
        app.quit()

    def test_startup_update_notifies_and_ignoring_version_survives_restart(self):
        config.save_config({"global_hotkey": False, "auto_check_self": False,
                            "web_guard_enabled": False, "onboarding_done": True})
        app = self.start_app()
        with patch("dkly_ip.ui.main_window.check_for_update", return_value=UPDATE) as check, \
                patch.object(app._tray, "notify") as notify:
            self.startup_check_now(app)
            self.wait_for(app.root, lambda: notify.called)
            self.assertEqual(app.btn_update.cget("text"), "↑ v2.8.0")
            self.assertTrue(app.btn_update.winfo_ismapped())
            self.assertIn("v2.8.0", notify.call_args.args[0])
            check.assert_called_once()
        app.open_update_dialog(app._latest_update)
        dialog = app._dialogs["检查更新"]
        self.find_widget(dialog, tk.Button, "忽略此版").invoke()
        app.root.update()
        self.assertEqual(config.load_config()["ignored_update_version"], "2.8.0")
        self.assertFalse(app.btn_update.winfo_ismapped())
        self.assertIsNone(app._latest_update)
        app.quit()

        restarted = self.start_app()
        with patch("dkly_ip.ui.main_window.check_for_update", return_value=UPDATE), \
                patch.object(restarted, "_show_update_badge", wraps=restarted._show_update_badge) as badge, \
                patch.object(restarted._tray, "notify") as notify, \
                patch("dkly_ip.ui.main_window.run_background", side_effect=lambda _r, _w, work, done: done(work(), None)):
            self.startup_check_now(restarted)
            self.wait_for(restarted.root, lambda: restarted._update_job is None)
            badge.assert_not_called()
            notify.assert_not_called()
            self.assertFalse(restarted.btn_update.winfo_ismapped())
        restarted.quit()

    def test_update_cancel_button_and_window_close_signal_transfer(self):
        config.save_config({"global_hotkey": False, "web_guard_enabled": False})
        app = self.start_app()
        for close_window in (False, True):
            started, stopped = threading.Event(), threading.Event()

            def download(_url, _path, *, cancel_event, **_options):
                started.set()
                if cancel_event.wait(2):
                    stopped.set()
                raise UpdateCancelled("已取消下载")

            with self.subTest(close_window=close_window), \
                    patch("dkly_ip.ui.dialogs.running_executable", return_value=None), \
                    patch("dkly_ip.ui.dialogs.filedialog.asksaveasfilename", return_value=str(self.path.parent / "new.exe")), \
                    patch("dkly_ip.ui.dialogs.download_release_asset", side_effect=download):
                app.open_update_dialog(UPDATE)
                dialog = app._dialogs["检查更新"]
                self.find_widget(dialog, tk.Button, "下载新版 EXE").invoke()
                self.wait_for(app.root, started.is_set)
                cancel = self.find_widget(dialog, tk.Button, "取消下载")
                self.assertEqual(str(cancel.cget("state")), "normal")
                if close_window:
                    dialog.destroy()
                else:
                    cancel.invoke()
                self.wait_for(app.root, stopped.is_set)
                if not close_window:
                    self.wait_for(app.root, lambda: "已取消下载" in self.labels(dialog))
                    dialog.destroy()
        app.quit()

    def test_update_install_handoff_and_unwritable_directory_offers_save_as(self):
        config.save_config({"global_hotkey": False, "web_guard_enabled": False})
        app = self.start_app()
        executable = str(self.path.parent / "PureIP.exe")
        staged = str(self.path.parent / "pureip-update-test.exe.new")
        with patch("dkly_ip.ui.dialogs.running_executable", return_value=executable), \
                patch("dkly_ip.ui.dialogs.stage_release_asset", return_value=staged) as stage, \
                patch("dkly_ip.ui.dialogs.launch_windows_update") as launch, \
                patch.object(app, "quit") as quit_app:
            app.open_update_dialog(UPDATE)
            dialog = app._dialogs["检查更新"]
            self.assertIsNotNone(self.find_widget(dialog, tk.Button, "仅下载安装包"))
            self.find_widget(dialog, tk.Button, "一键更新并重启").invoke()
            self.wait_for(app.root, lambda: quit_app.called)
            self.assertEqual(stage.call_args.args, (UPDATE["download_url"], executable))
            launch.assert_called_once_with(executable, staged)
            quit_app.assert_called_once()
            dialog.destroy()

        with patch("dkly_ip.ui.dialogs.running_executable", return_value=executable), \
                patch("dkly_ip.ui.dialogs.stage_release_asset", side_effect=UpdateDestinationError), \
                patch("dkly_ip.ui.dialogs.filedialog.asksaveasfilename", return_value="") as save_as, \
                patch("dkly_ip.ui.dialogs.launch_windows_update") as launch:
            app.open_update_dialog(UPDATE)
            dialog = app._dialogs["检查更新"]
            self.find_widget(dialog, tk.Button, "一键更新并重启").invoke()
            self.wait_for(app.root, lambda: save_as.called)
            self.assertIn("另存", save_as.call_args.kwargs["title"])
            launch.assert_not_called()
        app.quit()
