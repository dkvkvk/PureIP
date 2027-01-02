import ctypes
import json
import os
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
from unittest.mock import call, patch

from dkly_ip import config, win_hotkey
from dkly_ip.claude_browser import BrowserSample
from dkly_ip.claude_check import Check, ClaudeReport, LABELS, WEB_URL
from dkly_ip.claude_network import NetworkSample, Route
from dkly_ip.env_check import check_environment
from dkly_ip.reputation import _dnsbl_summary, build_reputation
from dkly_ip.scanner import summarize_scan
from dkly_ip.status import STATUS_BUSY, STATUS_CLEAN, STATUS_RISK, STATUS_WARN, assess_ip
from dkly_ip.updater import RELEASES_PAGE, UpdateCancelled, UpdateDestinationError
from dkly_ip.ui.main_window import App
from dkly_ip.ui.theme import THEMES
from dkly_ip.winapi import bind


UPDATE = {"current": "2.7.0", "latest": "2.8.0", "has_update": True, "notes": "offline fixture",
          "html_url": RELEASES_PAGE + "/tag/v2.8.0", "download_url": RELEASES_PAGE + "/download/v2.8.0/PureIP.exe"}
PAGES = ("home", "diag", "scan", "guard", "history", "settings", "claude")


def claude_report(previous=""):
    checks = {key: Check(STATUS_CLEAN, "检查完成") for key in LABELS}
    checks["web"] = Check(STATUS_CLEAN, "可连接 · 证书通过 · 25 ms")
    return ClaudeReport(checks, "Claude 入口可连接", "网络变化后请重新检查。", STATUS_CLEAN,
                        "2026-12-01 15:04:03", "8.8.8.8", country="US")


@unittest.skipUnless(sys.platform == "win32", "需要真实 Windows 桌面")
class WindowsDesktopTests(unittest.TestCase):
    def setUp(self):
        guard = patch("dkly_ip.ui.main_window.BrowserMonitor.configure")
        guard.start()
        self.addCleanup(guard.stop)
        claude = patch("dkly_ip.ui.pages.claude.run_claude_check", side_effect=claude_report)
        self.check_claude = claude.start()
        self.addCleanup(claude.stop)
        full = patch("dkly_ip.ui.pages.claude.run_network_checks", return_value=NetworkSample(
            ipv4=Route("8.8.8.8", "US"), ipv6=Route("2606:4700:4700::1111", "US"),
            resolvers=(Route("9.9.9.9", "US"),), profile={"ip": "8.8.8.8", "is_abuser": False},
            tor=frozenset({"4.4.4.4"}), browser=BrowserSample("complete", ("8.8.8.8",), ("1.1.1.1",))))
        self.check_network = full.start()
        self.addCleanup(full.stop)
        for target in ("urllib.request.urlopen", "socket.create_connection", "socket.getaddrinfo"):
            network = patch(target, side_effect=AssertionError("Desktop tests must remain offline"))
            network.start()
            self.addCleanup(network.stop)
        for name, result in (("is_autostart_enabled", False), ("is_autostart_minimized", False),
                             ("set_autostart", True)):
            registry = patch("dkly_ip.ui.pages.settings." + name, return_value=result)
            registry.start()
            self.addCleanup(registry.stop)
        profile = tempfile.TemporaryDirectory()
        self.addCleanup(profile.cleanup)
        env = patch.dict(os.environ, {"APPDATA": profile.name})
        env.start()
        self.addCleanup(env.stop)
        self.path = Path(config.config_path())

    def start_app(self, *, scaling=None, withdrawn=False):
        root = tk.Tk()
        self.addCleanup(self.destroy, root)
        if withdrawn:
            root.withdraw()
        if scaling is not None:
            previous_scaling = root.tk.call("tk", "scaling")
            root.tk.call("tk", "scaling", scaling)
            root.bind("<Destroy>", lambda event: root.tk.call("tk", "scaling", previous_scaling)
                      if event.widget is root else None, add="+")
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

    def start_tab_app(self, *, scaling=None, tray_active=False, **overrides):
        cfg = dict(clipboard_hint=False, global_hotkey=False, auto_check_self=False,
                   auto_check_update=False, auto_shrink_orb=False, onboarding_done=True,
                   web_guard_enabled=False)
        config.save_config(dict(cfg, **overrides))
        with patch("dkly_ip.ui.main_window.SystemTray") as tray:
            tray.return_value.active = tray_active
            tray.return_value.start_background.return_value = False
            tray.return_value.ready = True
            app = self.start_app(scaling=scaling)
        errors = patch.object(app.root, "report_callback_exception")
        callback_errors = errors.start()
        self.addCleanup(errors.stop)
        self.addCleanup(callback_errors.assert_not_called)
        self.addCleanup(self.close_tab_app, app)
        return app

    @staticmethod
    def close_tab_app(app):
        try:
            app.root.winfo_exists()
        except tk.TclError:
            return  # App.quit() already destroyed the Tk application.
        app.quit()

    def assert_active_tab(self, app, active):
        app.root.update()
        self.assertEqual(app._active_tab, active)
        self.assertEqual(tuple(app._nav_lines), PAGES)
        for tab_id, line in app._nav_lines.items():
            expected = "accent" if tab_id == active else "divider"
            self.assertEqual(line.cget("bg"), app.palette[expected], tab_id)
        self.assertEqual(bool(app.home_page.winfo_ismapped()), active == "home")
        for tab_id, tab in app._tabs.items():
            self.assertEqual(bool(tab.frame.winfo_ismapped()), tab_id == active, tab_id)

    @staticmethod
    def pending_timers(root):
        return set(root.tk.splitlist(root.tk.call("after", "info")))

    @staticmethod
    def diagnostics_result(_info, _key, **_options):
        return {"env": {}, "reputation": build_reputation(None), "risk": {}, "probes": []}

    def test_taskbar_entry_follows_orb_and_tray_visibility(self):
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32")
        ancestor = bind(user32, "GetAncestor", (wintypes.HWND, wintypes.UINT), wintypes.HWND)
        window_style = bind(user32, "GetWindowLongW", (wintypes.HWND, ctypes.c_int), wintypes.LONG)
        is_visible = bind(user32, "IsWindowVisible", (wintypes.HWND,), wintypes.BOOL)
        app_window, tool_window, layered = 0x40000, 0x80, 0x80000
        app = self.start_tab_app(tray_active=True)
        root = app.root

        def assert_style(expected, visible=True):
            root.update()
            hwnd = ancestor(root.winfo_id(), 2)
            style = window_style(hwnd, -20)
            self.assertEqual(style & (app_window | tool_window), expected)
            self.assertEqual(bool(is_visible(hwnd)), visible)
            return style

        assert_style(app_window)
        app.collapse(True)
        self.assertTrue(assert_style(tool_window) & layered)
        self.assertTrue(app.orb_frame.winfo_ismapped())
        app._orb_up(None)
        assert_style(app_window)
        self.assertTrue(app.body.winfo_ismapped())

        app.collapse(True)
        app.hide_to_tray()
        assert_style(tool_window, visible=False)
        app.collapse(False)
        self.assertEqual(root.state(), "withdrawn")
        assert_style(app_window, visible=False)
        app.activate()
        assert_style(app_window)
        self.assertTrue(app.body.winfo_ismapped())
        app.quit()

    def test_orb_switch_presents_only_the_completed_layout(self):
        from ctypes import wintypes

        app = self.start_tab_app(geometry="620x540+30+40")
        root = app.root
        user32 = ctypes.WinDLL("user32")
        gdi32 = ctypes.WinDLL("gdi32")
        create_region = bind(gdi32, "CreateRectRgn", (ctypes.c_int,) * 4, wintypes.HRGN)
        get_region = bind(user32, "GetWindowRgn", (wintypes.HWND, wintypes.HRGN), ctypes.c_int)
        get_rect = bind(user32, "GetWindowRect", (wintypes.HWND, ctypes.POINTER(wintypes.RECT)), wintypes.BOOL)
        get_bounds = bind(gdi32, "GetRgnBox", (wintypes.HRGN, ctypes.POINTER(wintypes.RECT)), ctypes.c_int)
        delete_region = bind(gdi32, "DeleteObject", (wintypes.HRGN,), wintypes.BOOL)
        set_visible = bind(user32, "ShowWindow", (wintypes.HWND, ctypes.c_int), wintypes.BOOL)
        is_visible = bind(user32, "IsWindowVisible", (wintypes.HWND,), wintypes.BOOL)
        presented = []

        def record_show(hwnd, command):
            if command != 0:
                region = create_region(0, 0, 0, 0)
                box = wintypes.RECT()
                try:
                    has_region = get_region(hwnd, region)
                    if has_region:
                        get_bounds(region, ctypes.byref(box))
                finally:
                    delete_region(region)
                rect = wintypes.RECT()
                get_rect(hwnd, ctypes.byref(rect))
                layout = app.orb_frame if app.collapsed else app.wrap
                layout_rect = wintypes.RECT()
                get_rect(layout.winfo_id(), ctypes.byref(layout_rect))
                child = app.orb_icon if app.collapsed else app.bar
                child_rect = wintypes.RECT()
                get_rect(child.winfo_id(), ctypes.byref(child_rect))
                presented.append((rect.right - rect.left, rect.bottom - rect.top,
                                  app.wrap.winfo_manager(), app.orb_frame.winfo_manager(),
                                  bool(is_visible(hwnd)),
                                  (box.right, box.bottom) if has_region else None,
                                  (layout_rect.right - layout_rect.left, layout_rect.bottom - layout_rect.top),
                                  child_rect.right - child_rect.left))
            return set_visible(hwnd, command)

        def watch_binding(library, name, argtypes, restype):
            return record_show if name == "ShowWindow" else bind(library, name, argtypes, restype)

        with patch("dkly_ip.ui.widgets.bind", side_effect=watch_binding):
            app.collapse(True)
            app.collapse(False)
        self.assertEqual(presented, [
            (58, 58, "", "place", False, None, (58, 58), 58),
            (620, 540, "place", "", False, (620, 540), (620, 540), 600),
        ])
        root.geometry("680x560")
        root.update()
        self.assertEqual((app.wrap.winfo_width(), app.wrap.winfo_height()), (680, 560))
        app.quit()

    def test_navigation_tabs_and_open_actions_stay_in_single_window(self):
        app = self.start_tab_app()
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result), \
                patch("dkly_ip.ui.pages.settings.check_for_update", return_value=UPDATE) as check:
            for tab_id in PAGES:
                with self.subTest(nav=tab_id):
                    app._nav_buttons[tab_id].event_generate("<Button-1>")
                    self.assert_active_tab(app, tab_id)
            for action, expected in ((app.open_diagnostics, "diag"), (app.open_bulk, "scan"),
                                     (app.open_web_guard, "guard"), (app.open_history, "history"),
                                     (app.open_settings, "settings"), (app.open_update_dialog, "settings"),
                                     (app.open_claude, "claude")):
                with self.subTest(action=action.__name__):
                    app.switch_tab("home")
                    with patch("tkinter.Toplevel", side_effect=AssertionError("Unexpected Toplevel")) as toplevel:
                        action()
                        self.assert_active_tab(app, expected)
                    toplevel.assert_not_called()
            self.wait_for(app.root, lambda: app._tabs["settings"].upd_state["info"] == UPDATE)
            check.assert_called_once_with()
        self.assertIsNone(self.find_widget(app.root, tk.Toplevel))
        app.quit()

    def test_primary_buttons_fit_small_window_at_scaling_2(self):
        app = self.start_tab_app(scaling=2.0, geometry="580x500+20+20", web_guard_enabled=True)
        root = app.root
        self.assertAlmostEqual(float(root.tk.call("tk", "scaling")), 2.0, places=1)
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result):
            for tab_id, names in (
                ("home", ("查询", "本机")),
                ("diag", ("复制报告", "重新体检")),
                ("scan", ("扫描剪贴板", "导入日志", "开始扫描")),
                ("guard", ("暂停护盾", "刷新")),
                ("history", ("清空历史",)),
                ("settings", ("检查更新", "恢复默认", "保存")),
                ("claude", ("复制摘要", "重新检查", "打开 Claude", "WebRTC 自检", "一键全检")),
            ):
                app.switch_tab(tab_id)
                tab = app._tabs.get(tab_id)
                if tab_id == "diag":
                    self.wait_for(root, lambda: not tab._running)
                if tab_id == "claude":
                    self.wait_for(root, lambda: not app._claude_running)
                root.update()
                for name in names:
                    with self.subTest(tab=tab_id, button=name):
                        button = (self.find_widget(app.home_page, tk.Label, name) if tab_id == "home"
                                  else self.find_widget(tab.frame, tk.Button, name))
                        self.assertIsNotNone(button)
                        self.assertTrue(button.winfo_ismapped())
                        for bounds in (root, tab.canvas) if name == "检查更新" else (root,):
                            self.assertGreaterEqual(button.winfo_rootx(), bounds.winfo_rootx())
                            self.assertGreaterEqual(button.winfo_rooty(), bounds.winfo_rooty())
                            self.assertLessEqual(button.winfo_rootx() + button.winfo_width(),
                                                 bounds.winfo_rootx() + bounds.winfo_width())
                            self.assertLessEqual(button.winfo_rooty() + button.winfo_height(),
                                                 bounds.winfo_rooty() + bounds.winfo_height())
                        self.assertGreaterEqual(button.winfo_width(), button.winfo_reqwidth())
                        self.assertGreaterEqual(button.winfo_height(), button.winfo_reqheight())
        app.quit()

    def test_ctrl_number_shortcuts_switch_pages_and_preserve_input(self):
        app = self.start_tab_app()
        app.entry.focus_force()
        app.entry.insert(0, "8.8.8.8")
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result):
            for index, page in enumerate(PAGES, 1):
                app.root.focus_force()
                app.root.event_generate("<Control-Key-%d>" % index)
                self.assert_active_tab(app, page)
        self.assertEqual(app.entry.get(), "8.8.8.8")
        app.quit()

    def test_ctrl_f_focuses_home_and_history_search(self):
        app = self.start_tab_app()
        for page in ("home", "history"):
            app.switch_tab(page)
            app.root.update()
            app.root.focus_force()
            app.root.event_generate("<Control-f>")
            app.root.update()
            expected = app.entry if page == "home" else app._tabs["history"].search_entry
            self.assertIs(app.root.focus_get(), expected)
        app.quit()

    def test_refresh_shortcuts_use_the_active_page(self):
        app = self.start_tab_app()
        with patch.object(app, "check_self_ip") as check:
            app.root.focus_force()
            app.root.event_generate("<F5>")
            check.assert_called_once_with()
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result):
            app.open_diagnostics()
            page = app._tabs["diag"]
            self.wait_for(app.root, lambda: not page._running)
            with patch.object(page, "run") as run:
                app.root.event_generate("<Control-r>")
                run.assert_called_once_with()
        app.open_web_guard()
        with patch.object(app._tabs["guard"], "refresh") as refresh:
            app.root.event_generate("<F5>")
            refresh.assert_called_once_with()
        app.open_claude()
        with patch.object(app._tabs["claude"], "run") as run:
            app.root.event_generate("<Control-r>")
            run.assert_called_once_with()
        app.quit()

    def test_claude_launch_copy_and_open_are_isolated_from_home_and_account_data(self):
        app = self.start_tab_app(auto_check_self=True)
        app.last_result = {"kind": "ip", "data": {"ip": "1.1.1.1"}}
        before = self.path.read_bytes()
        with patch.object(app, "_open_url") as browser, patch.object(app, "_clipboard") as copy, \
                patch.object(app, "check_self_ip") as home:
            app.handle_launch(["--claude"], initial=True)
            self.assert_active_tab(app, "claude")
            self.wait_for(app.root, lambda: not app._claude_running)
            home.assert_not_called()
            browser.assert_not_called()
            self.check_claude.assert_called_once_with("")
            page = app._tabs["claude"]
            self.assertIn("证书通过", page.rows["web"][1].cget("text"))
            page.copy_btn.invoke()
            app._foot_links[0].event_generate("<Button-1>")
            self.assertEqual(copy.call_args_list, [call(app._claude_report.summary())] * 2)
            self.assertNotIn("8.8.8.8", copy.call_args.args[0])
            self.assertNotIn("1.1.1.1", copy.call_args.args[0])
            page.open_btn.invoke()
            browser.assert_called_once_with(WEB_URL)
            page.rtc_btn.invoke()
            local_url = browser.call_args.args[0]
            self.assertTrue(local_url.startswith("file:///"))
            self.assertTrue(local_url.endswith("/assets/webrtc.html"))
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(app.history, [])
            self.assertIsNone(app._egress)
            self.assertEqual(app.last_result["data"]["ip"], "1.1.1.1")

    def test_claude_expiry_and_unconfirmed_results_disable_open_and_never_copy_stale_data(self):
        app = self.start_tab_app()
        app.open_claude()
        page = app._tabs["claude"]
        self.wait_for(app.root, lambda: not app._claude_running)
        with patch.object(app, "_open_url") as browser, patch.object(app, "_clipboard") as copy:
            app._claude_report.finished -= 61
            page.open_btn.invoke()
            self.assertIn("过期", page.headline.cget("text"))
            self.assertEqual(str(page.open_btn.cget("state")), "disabled")
            unsafe = claude_report()
            unsafe.status = STATUS_RISK
            unsafe.checks["web"] = Check(STATUS_RISK, "异常跳转", "redirect")
            self.check_claude.side_effect = [unsafe, OSError("private error")]
            page.run_btn.invoke()
            self.assertEqual(str(page.copy_btn.cget("state")), "disabled")
            self.wait_for(app.root, lambda: not app._claude_running)
            self.check_claude.assert_called_with("8.8.8.8")
            page.open_btn.invoke()
            page.open_web()
            self.assertIn("异常跳转", page.rows["web"][1].cget("text"))
            page.run_btn.invoke()
            self.wait_for(app.root, lambda: not app._claude_running)
            self.assertIsNone(app._claude_report)
            self.assertEqual(str(page.open_btn.cget("state")), "disabled")
            self.assertNotIn("private error", "".join(self.labels(page.frame)))
            app._copy_active_result()
            copy.assert_not_called()
            browser.assert_not_called()

    def test_claude_full_check_one_click_combines_results_and_only_copies_redacted_data(self):
        app = self.start_tab_app(scaling=2.0, geometry="580x500+20+20")
        before = self.path.read_bytes()
        app.open_claude()
        page = app._tabs["claude"]
        self.wait_for(app.root, lambda: not app._claude_running)
        self.check_network.assert_not_called()
        self.assertFalse(page.network_box.winfo_ismapped())
        with patch.object(app, "_open_url") as launch, patch.object(app, "_clipboard") as copy:
            page.full_btn.invoke()
            self.assertEqual(str(page.open_btn.cget("state")), "disabled")
            self.assertEqual(str(page.copy_btn.cget("state")), "disabled")
            self.wait_for(app.root, lambda: not app._claude_running)
            app.root.update()
            self.assertTrue(page.network_box.winfo_ismapped())
            self.check_network.assert_called_once()
            self.assertEqual(Path(self.check_network.call_args.args[0]).name, "claude_network.html")
            self.assertIn("全检", page.stamp.cget("text"))
            self.assertIn("WebRTC", page.headline.cget("text"))
            self.assertEqual(app._claude_report.status, STATUS_RISK)
            for key in ("reputation", "resolver", "ipv4", "ipv6", "browser", "webrtc"):
                self.assertEqual(page.rows[key][1].cget("text"), app._claude_report.checks[key].detail)
            page.open_web()
            launch.assert_not_called()
            app._copy_active_result()
            text = copy.call_args.args[0]
            self.assertIn("一键全检", text)
            self.assertIn("DNS 出口", text)
            self.assertIn("IPv6", text)
            self.assertNotIn("未测实际", text)
            for ip in ("8.8.8.8", "1.1.1.1", "9.9.9.9", "2606:4700", "4.4.4.4"):
                self.assertNotIn(ip, text)
            self.assertEqual(app.history, [])
            self.assertEqual(self.path.read_bytes(), before)
            self.assertIsNone(app._egress)
            app._claude_report.finished -= 61
            app.switch_tab("home")
            app.open_claude()
            self.assertIn("过期", page.headline.cget("text"))
            self.assertEqual(str(page.open_btn.cget("state")), "disabled")
            self.check_network.assert_called_once()
            page.run_btn.invoke()
            self.wait_for(app.root, lambda: not app._claude_running)
            self.assertFalse(page.network_box.winfo_ismapped())
            self.assertNotIn("webrtc", app._claude_report.checks)
            self.check_network.assert_called_once()

    def test_claude_full_check_joins_pending_basic_check_and_survives_theme_change(self):
        app = self.start_tab_app()
        allow_basic = threading.Event()
        self.addCleanup(allow_basic.set)

        def check(previous):
            allow_basic.wait(3)
            return claude_report(previous)

        self.check_claude.side_effect = check
        app.open_claude()
        page = app._tabs["claude"]
        page.full_btn.invoke()
        page.run_full()
        page.run()
        self.wait_for(app.root, lambda: app._claude_job.network is not None)
        self.assertTrue(app._claude_running)
        app.switch_tab("home")
        app.cycle_theme()
        app.open_claude()
        new = app._tabs["claude"]
        self.assertIsNot(page, new)
        self.assertEqual(str(new.full_btn.cget("state")), "disabled")
        allow_basic.set()
        self.wait_for(app.root, lambda: not app._claude_running)
        self.assertIn("WebRTC", new.headline.cget("text"))
        self.check_claude.assert_called_once_with("")
        self.check_network.assert_called_once()

    def test_claude_inline_explanations_scroll_into_view_and_reset_without_new_requests(self):
        app = self.start_tab_app(scaling=8 / 3, geometry="580x500+20+20")
        app.open_claude()
        page = app._tabs["claude"]
        page.run_full()
        self.wait_for(app.root, lambda: not app._claude_running)
        app.root.update()
        self.assertIn(page.stamp.cget("text"), ("全检", "全检 · 15:04:03"))
        self.assertLessEqual(app.f_tiny.measure(page.stamp.cget("text")), page.stamp.winfo_width())
        page.details["resolver"].invoke()
        key, detail = page._expanded
        self.assertEqual(key, "resolver")
        self.assertIn("递归", detail.cget("text"))
        self.assertEqual(page.details[key].cget("text"), "收起")
        page.rows["webrtc"][1].event_generate("<Button-1>")
        app.root.update()
        self.assertFalse(detail.winfo_exists())
        self.assertEqual(page.details["resolver"].cget("text"), "解析")
        self.assertEqual(page._expanded[0], "webrtc")
        self.assertIn("隐私", page._expanded[1].cget("text"))
        offset = page.details["webrtc"].winfo_rooty() - page.canvas.winfo_rooty()
        self.assertGreaterEqual(offset, -1)
        self.assertLess(offset, page.canvas.winfo_height())
        page.details["webrtc"].invoke()
        self.assertIsNone(page._expanded)
        page.details["ipv6"].invoke()
        self.check_network.assert_called_once()
        page.run_btn.invoke()
        self.assertIsNone(page._expanded)
        self.wait_for(app.root, lambda: not app._claude_running)
        self.assertFalse(page.network_box.winfo_ismapped())
        self.check_network.assert_called_once()

    def test_claude_missing_browser_degrades_and_quit_signals_listener(self):
        app = self.start_tab_app()
        app.open_claude()
        self.wait_for(app.root, lambda: not app._claude_running)
        page = app._tabs["claude"]
        self.check_network.side_effect = OSError("secret detail")
        page.run_full()
        self.wait_for(app.root, lambda: not app._claude_running)
        self.assertIn("未确认", page.rows["webrtc"][1].cget("text"))
        self.assertIn("证书通过", page.rows["web"][1].cget("text"))
        self.assertNotIn("secret detail", app._claude_report.summary())
        self.assertEqual(app._claude_report.status, STATUS_WARN)
        stopped = threading.Event()

        def wait_for_quit(_page, cancel):
            if cancel.wait(3):
                stopped.set()
            return NetworkSample()

        self.check_network.side_effect = wait_for_quit
        page.run_full()
        self.wait_for(app.root, lambda: app._claude_job.report is not None)
        app.quit()
        self.assertTrue(stopped.wait(1))

    def test_claude_in_flight_theme_rebuild_and_reentry_use_one_job(self):
        app = self.start_tab_app(theme="violet")
        release, started = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def check(previous):
            started.set()
            release.wait(3)
            return claude_report(previous)

        self.check_claude.side_effect = check
        app.open_claude()
        page = app._tabs["claude"]
        self.assertTrue(started.wait(1))
        self.assertTrue(app._claude_running)
        self.assertEqual(str(page.open_btn.cget("state")), "disabled")
        page.run()
        app.switch_tab("home")
        app.open_claude()
        app.cycle_theme()
        self.assertFalse(page.frame.winfo_exists())
        self.assert_active_tab(app, "claude")
        new = app._tabs["claude"]
        self.assertEqual(new.frame.cget("bg"), "#09090B")
        release.set()
        self.wait_for(app.root, lambda: not app._claude_running)
        self.assertEqual(str(new.open_btn.cget("state")), "normal")
        self.assertIn(new._expiry, self.pending_timers(app.root))
        expiry = new._expiry
        app.cycle_theme()
        self.assertNotIn(expiry, self.pending_timers(app.root))
        self.check_claude.assert_called_once_with("")
        app.quit()

    def test_escape_closes_the_guide_before_collapsing_the_main_window(self):
        app = self.start_tab_app()
        app.open_guide()
        app.root.update()
        guide = app._dialogs["PureIP 新手引导"]
        guide.event_generate("<Escape>")
        app.root.update()
        self.assertFalse(guide.winfo_exists())
        self.assertIsNone(app._guide_reposition)
        self.assertFalse(app.collapsed)
        app.root.focus_force()
        app.root.event_generate("<Escape>")
        app.root.update()
        self.assertTrue(app.collapsed)
        app.quit()

    def test_hidden_diagnostics_gauge_pauses_and_resumes_until_result(self):
        app = self.start_tab_app()
        finish = threading.Event()
        self.addCleanup(finish.set)

        def diagnostics(*args, **kwargs):
            finish.wait(3)
            return self.diagnostics_result(*args, **kwargs)

        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=diagnostics):
            app.open_diagnostics()
            app.root.update()
            page = app._tabs["diag"]
            gauge = page.diag_gauge
            first = gauge._spin_job
            self.assertIsNotNone(first)
            app.switch_tab("home")
            app.root.update()
            self.assertIsNone(gauge._spin_job)
            self.assertNotIn(first, self.pending_timers(app.root))
            app.open_diagnostics()
            app.root.update()
            self.assertIsNotNone(gauge._spin_job)
            finish.set()
            self.wait_for(app.root, lambda: not page._running)
            self.assertIsNone(gauge._spin_job)
        app.quit()

    def test_home_gauge_pauses_in_orb_and_tray_and_releases_on_destroy(self):
        app = self.start_tab_app(tray_active=True)
        gauge = app.orbit_gauge
        gauge.set_state(None, STATUS_BUSY)
        self.assertIsNotNone(gauge._spin_job)
        app.collapse(True)
        app.root.update()
        self.assertIsNone(gauge._spin_job)
        app.collapse(False)
        app.root.update()
        self.assertIsNotNone(gauge._spin_job)
        app.hide_to_tray()
        app.root.update()
        self.assertIsNone(gauge._spin_job)
        app.activate()
        app.root.update()
        timer = gauge._spin_job
        self.assertIsNotNone(timer)
        app.quit()
        self.assertNotIn(timer, self.pending_timers(app.root))

    def test_shutdown_cancels_startup_shape_and_service_jobs(self):
        app = self.start_tab_app(onboarding_done=False, auto_check_update=True, web_guard_enabled=True)
        root = app.root
        pending = set()
        for field in ("_tray_poll", "_hotkey_poll", "_monitor_job", "_shrink_job"):
            job = root.after(3000, lambda: None)
            setattr(app, field, job)
            pending.add(job)
        app.handle_launch([], initial=True)
        app.listen_for_launches(Queue(), [])
        app._schedule_shape(100, 100)
        app.open_help()
        pending.update(self.pending_timers(root))
        self.assertGreaterEqual(len(pending), 9)
        app.quit()
        self.assertFalse(pending & self.pending_timers(root))

    def test_shape_recalculation_ignores_moves_and_coalesces_size_changes(self):
        app = self.start_tab_app()
        root = app.root
        with patch("dkly_ip.ui.main_window.apply_window_shape") as apply_shape:
            root.geometry("+35+55")
            root.update()
            apply_shape.assert_not_called()
            root.geometry("650x550")
            root.geometry("685x570")
            root.update()
            apply_shape.assert_called_once_with(root, "round", 685, 570, radius=24)
        app.quit()

    def test_adaptive_wrap_tracks_resize_across_all_four_themes(self):
        app = self.start_tab_app(scaling=2.0, geometry="580x500+20+20")
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result):
            for theme in THEMES:
                app.set_theme(theme)
                for page, label in (
                    ("home", lambda: app.sub_label),
                    ("diag", lambda: app._tabs["diag"].source_label),
                    ("claude", lambda: app._tabs["claude"].advice),
                    ("settings", lambda: app._tabs["settings"].live_summary),
                ):
                    with self.subTest(theme=theme, page=page):
                        app.switch_tab(page)
                        current = label()
                        widths = []
                        for width in (580, 720):
                            app.root.geometry("%dx500" % width)
                            app.root.update()
                            wrap = app.root.winfo_pixels(current.cget("wraplength"))
                            self.assertGreater(wrap, 0)
                            self.assertLessEqual(wrap, current.winfo_width())
                            widths.append(wrap)
                        self.assertGreater(widths[1], widths[0])
        app.quit()

    def test_primary_controls_fit_at_windows_dpi_percentages(self):
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=self.diagnostics_result):
            for percent in (100, 125, 150, 200):
                app = self.start_tab_app(scaling=percent * 4 / 300, geometry="580x500+20+20")
                self.assertGreaterEqual(app.search_row.winfo_height(), app.entry.winfo_reqheight())
                for page, text in (("diag", "复制报告"), ("scan", "开始扫描"),
                                   ("scan", "扫描剪贴板"), ("scan", "导入日志"),
                                   ("guard", "刷新"), ("history", "清空历史"), ("settings", "保存"),
                                   ("claude", "复制摘要"), ("claude", "打开 Claude"), ("claude", "WebRTC 自检"),
                                   ("claude", "一键全检")):
                    with self.subTest(percent=percent, page=page):
                        app.switch_tab(page)
                        app.root.update()
                        button = self.find_widget(app._tabs[page].frame, tk.Button, text)
                        self.assertTrue(button.winfo_ismapped())
                        self.assertGreaterEqual(button.winfo_width(), button.winfo_reqwidth())
                        self.assertGreaterEqual(button.winfo_height(), button.winfo_reqheight())
                        self.assertLessEqual(button.winfo_rootx() + button.winfo_width(),
                                             app.root.winfo_rootx() + app.root.winfo_width())
                        self.assertLessEqual(button.winfo_rooty() + button.winfo_height(),
                                             app.root.winfo_rooty() + app.root.winfo_height())
                app.quit()

    def test_minimized_start_waits_for_tray_readiness_before_mapping(self):
        config.save_config({"global_hotkey": False, "auto_check_self": False, "auto_check_update": False,
                            "web_guard_enabled": False})
        with patch("dkly_ip.ui.main_window.SystemTray") as tray:
            tray.return_value.ready = False
            tray.return_value.active = False
            tray.return_value.start_background.return_value = True
            tray.return_value.actions = Queue()
            app = self.start_app(withdrawn=True)
            app.listen_for_launches(Queue(), ["--minimized"])
            self.wait_for(app.root, lambda: app._instance_job is not None)
            self.assertEqual(app.root.state(), "withdrawn")
            tray.return_value.ready = True
            tray.return_value.active = True
            self.wait_for(app.root, lambda: app.btn_tray is not None)
            self.assertEqual(app.root.state(), "withdrawn")
        app.quit()

    def test_carbon_switch_refreshes_window_dialog_and_tray_icon_pack(self):
        app = self.start_tab_app()
        app.open_help()
        help_window = app._dialogs["帮助"]
        with patch("dkly_ip.ui.main_window.set_icon") as icons:
            app.set_theme("carbon")
            icons.assert_has_calls((call(app.root, pack="carbon"), call(help_window, pack="carbon")))
            app._tray.set_icon_pack.assert_called_with("carbon")
            app.set_theme("snow")
            self.assertIn(call(app.root, pack=""), icons.call_args_list)
            app._tray.set_icon_pack.assert_called_with("")
        app.quit()

    def assert_carbon(self, app):
        self.assertEqual(app.theme_id, "carbon")
        self.assertEqual(config.load_config()["theme"], "carbon")
        self.assertEqual(app.root.cget("bg"), "#09090B")
        for icon in (app.card_badge, app.orb_icon):
            self.assertEqual(icon._pack, "carbon")
            self.assertTrue(icon.cget("image"))
        gauge = app.orbit_gauge
        self.assertEqual(gauge.cget("bg"), THEMES["carbon"]["card"])
        self.assertIn("arc", [gauge.type(item) for item in gauge.find_all()])
        self.assertIn("42", [gauge.itemcget(item, "text") for item in gauge.find_all()
                             if gauge.type(item) == "text"])

    def test_carbon_from_cycle_and_settings_rebuilds_active_tab(self):
        app = self.start_tab_app(theme="violet")
        app.orbit_gauge.set_state(42, STATUS_WARN)
        self.assertEqual(app.card_badge._pack, "")
        original_image = app.card_badge.cget("image")
        app.cycle_theme()
        self.assert_carbon(app)
        self.assertNotEqual(app.card_badge.cget("image"), original_image)
        app.cycle_theme()
        app.open_settings()
        old = app._tabs["settings"]
        self.find_widget(old.frame, tk.Radiobutton, THEMES["carbon"]["name"]).invoke()
        self.find_widget(old.frame, tk.Button, "保存").invoke()
        self.assertFalse(old.frame.winfo_exists())
        self.assert_active_tab(app, "settings")
        current = app._tabs["settings"]
        self.assertEqual(current.frame.cget("bg"), "#09090B")
        self.assertEqual(current.selected_theme.get(), "carbon")
        self.assert_carbon(app)
        app.quit()

    def test_rebuilding_diagnostics_clears_old_background_and_gauge_timers(self):
        app = self.start_tab_app(theme="violet")
        started = threading.Event()
        finish = threading.Event()
        self.addCleanup(finish.set)

        def diagnostics(*args, **kwargs):
            started.set()
            finish.wait(3)
            return self.diagnostics_result(*args, **kwargs)

        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", side_effect=diagnostics):
            previous_timers = self.pending_timers(app.root)
            app.open_diagnostics()
            self.assertTrue(started.wait(1))
            app.root.update()
            old = app._tabs["diag"]
            old.diag_gauge.set_state(None, STATUS_BUSY)
            old_timers = self.pending_timers(app.root) - previous_timers
            self.assertIn(old.diag_gauge._spin_job, old_timers)
            self.assertGreaterEqual(len(old_timers), 2)
            app.cycle_theme()
            self.assertFalse(old.frame.winfo_exists())
            self.assertFalse(old_timers & self.pending_timers(app.root))
            self.assert_active_tab(app, "diag")
            new = app._tabs["diag"]
            self.assertEqual(new.frame.cget("bg"), "#09090B")
            self.assertEqual(new.diag_gauge.cget("bg"), "#09090B")
            finish.set()
            self.wait_for(app.root, lambda: not new._running)
        app.quit()

    def test_settings_theme_change_and_cancel_discard_staged_update(self):
        app = self.start_tab_app(theme="violet")
        executable = str(self.path.parent / "PureIP.exe")
        staged = self.path.parent / "PureIP.exe.new"
        written = threading.Event()

        def download(_url, _executable, **_options):
            staged.write_bytes(b"MZ offline fixture")
            written.set()
            return str(staged)

        with patch("dkly_ip.ui.pages.settings.running_executable", return_value=executable), \
                patch("dkly_ip.ui.pages.settings.stage_release_asset", side_effect=download), \
                patch("dkly_ip.ui.pages.settings.launch_windows_update") as launch:
            for cancel_in_settings in (False, True):
                with self.subTest(cancel_in_settings=cancel_in_settings):
                    written.clear()
                    app.open_update_dialog(UPDATE)
                    tab = app._tabs["settings"]
                    self.find_widget(tab.frame, tk.Button, "一键更新并重启").invoke()
                    transfer = tab.upd_state["download"]
                    self.assertTrue(written.wait(1))
                    timer = transfer["timer"]
                    self.assertIn(timer, self.pending_timers(app.root))
                    if cancel_in_settings:
                        self.find_widget(tab.frame, tk.Button, "取消下载").invoke()
                        self.wait_for(app.root, lambda: "已取消下载" in self.labels(tab.frame))
                    else:
                        app.cycle_theme()
                    self.assertTrue(transfer["cancel"].is_set())
                    self.assertNotIn(timer, self.pending_timers(app.root))
                    self.wait_for(app.root, lambda: not staged.exists())
                    self.assert_active_tab(app, "settings")
                    self.assertIsNone(app._tabs["settings"].upd_state["download"])
                    launch.assert_not_called()
        app.quit()

    def test_scanner_keeps_public_ip_check_on_home(self):
        app = self.start_tab_app()
        with patch.object(app, "check_self_ip") as check:
            app.open_bulk()
            self.assert_active_tab(app, "scan")
            tab = app._tabs["scan"]
            self.assertIsNotNone(self.find_widget(tab.frame, tk.Button, "扫描剪贴板"))
            self.assertIsNone(self.find_widget(tab.frame, tk.Button, "查我的公网 IP"))
            check.assert_not_called()
            app.switch_tab("home")
            app.root.update()
            app.btn_self.event_generate("<Button-1>")
            check.assert_called_once_with()
        app.quit()

    def test_scan_clipboard_starts_directly_and_only_previews_ip_addresses(self):
        app = self.start_tab_app()
        app.open_bulk()
        tab = app._tabs["scan"]
        with patch.object(tab.frame, "clipboard_get",
                          return_value="request note 8.8.8.8 via 10.0.0.2; retry 8.8.8.8; 1.1.1.1"), \
                patch("dkly_ip.ui.pages.scanner.scan_ips_batch",
                      return_value={"entries": [], "summary": summarize_scan([])}) as scan:
            self.assertIsNone(tab.cancel_event)
            self.assertEqual(str(tab.clipboard_btn.cget("state")), "normal")
            tab.clipboard_btn.invoke()
            self.assertIsNotNone(tab.cancel_event)
            self.assertEqual(str(tab.clipboard_btn.cget("state")), "disabled")
            self.assertEqual(str(tab.import_btn.cget("state")), "disabled")
            self.wait_for(app.root, lambda: tab.cancel_event is None)
        self.assertEqual(scan.call_count, 1)
        self.assertEqual(scan.call_args.args, (["8.8.8.8", "1.1.1.1"], None))
        self.assertEqual(scan.call_args.kwargs["counts"], {"8.8.8.8": 2, "1.1.1.1": 1})
        self.assertEqual(tab.entry.get("1.0", "end-1c"), "8.8.8.8  # 2x\n1.1.1.1  # 1x")
        self.assertEqual(str(tab.clipboard_btn.cget("state")), "normal")
        self.assertEqual(str(tab.import_btn.cget("state")), "normal")
        app.quit()

    def test_invalid_clipboard_preserves_draft_and_explains_next_action(self):
        app = self.start_tab_app()
        app.open_bulk()
        tab = app._tabs["scan"]
        tab.entry.insert("1.0", "8.8.8.8")
        cases = (
            (tk.TclError("clipboard unavailable"), "请先复制"),
            ("no IP in this text", "没有找到 IP"),
            ("10.0.0.2", "只找到内网地址"),
            ("x" * 33, "剪贴板内容太长"),
        )
        with patch("dkly_ip.ui.pages.scanner.LOG_TEXT_LIMIT", 32), \
                patch("dkly_ip.ui.pages.scanner.scan_ips_batch") as scan:
            for result, message in cases:
                with self.subTest(message=message), \
                        patch.object(tab.frame, "clipboard_get", side_effect=[result]):
                    tab.clipboard_btn.invoke()
                    self.assertIn(message, tab.summary_label.cget("text"))
                    self.assertEqual(tab.entry.get("1.0", "end-1c"), "8.8.8.8")
        scan.assert_not_called()
        app.quit()

    def test_import_loads_a_preview_and_keeps_the_scan_confirmation(self):
        app = self.start_tab_app()
        app.open_bulk()
        tab = app._tabs["scan"]
        log = self.path.parent / "access.log"
        log.write_text("8.8.8.8 request\n8.8.8.8 retry\n192.168.0.1 internal", encoding="utf-8")
        with patch("dkly_ip.ui.pages.scanner.filedialog.askopenfilename", return_value=str(log)), \
                patch("dkly_ip.ui.pages.scanner.scan_ips_batch") as scan:
            tab.import_btn.invoke()
        scan.assert_not_called()
        self.assertEqual(tab.entry.get("1.0", "end-1c"), "8.8.8.8  # 2x")
        self.assertIn("开始扫描", tab.summary_label.cget("text"))
        app.quit()

    def test_scan_extracts_counts_renders_filters_and_opens_result(self):
        app = self.start_tab_app()
        app.open_bulk()
        tab = app._tabs["scan"]
        pairs = [("8.8.8.8", STATUS_RISK, 2), ("1.1.1.1", STATUS_WARN, 1), ("9.9.9.9", STATUS_CLEAN, 1)]
        entries = [dict(ip=ip, level=level, count=count, score=score, cc="JP", city="Tokyo",
                        org="Test ISP", error=None, reasons=[], label=level, info={"ip": ip})
                   for (ip, level, count), score in zip(pairs, (80, 40, 0))]
        tab.entry.insert("1.0", "8.8.8.8 accepted\n192.168.1.2 -> 1.1.1.1\n8.8.8.8 127.0.0.1 9.9.9.9")
        finish = threading.Event()
        self.addCleanup(finish.set)

        def scan(_ips, _key, *, progress_cb, **_options):
            progress_cb(2, 3)
            finish.wait(3)
            return {"entries": entries, "summary": summarize_scan(entries)}

        with patch("dkly_ip.ui.pages.scanner.scan_ips_batch", side_effect=scan) as scans:
            tab.go_btn.invoke()
            self.wait_for(app.root, lambda: tab.summary_label.cget("text") == "正在扫描… 2 / 3")
            self.assertEqual(scans.call_args.args, ([ip for ip, _, _ in pairs], None))
            self.assertEqual(scans.call_args.kwargs["counts"], {ip: count for ip, _, count in pairs})
            finish.set()
            self.wait_for(app.root, lambda: tab.cancel_event is None)
        for mode, label, ips in (
            ("risk", "高风险 (1)", ("8.8.8.8",)),
            ("warn_risk", "注意+风险 (2)", ("8.8.8.8", "1.1.1.1")),
            ("clean", "纯净 (1)", ("9.9.9.9",)),
        ):
            with self.subTest(filter=mode):
                button = tab.filter_btns[mode]
                self.assertEqual(button.cget("text"), label)
                button.invoke()
                self.assertEqual(tuple(tab.line_ips.values()), ips)
                rows = tab.result.get("1.0", "end")
                for ip, _, _ in pairs:
                    self.assertEqual(ip in rows, ip in ips)
                if mode != "clean":
                    self.assertIn("2x", rows)
        tab.result.see("3.0")
        app.root.update()
        x, y, _, _ = tab.result.bbox("3.0")
        with patch.object(app, "run_query") as query:
            tab._on_double_click(SimpleNamespace(x=x, y=y))
            query.assert_called_once_with()
        self.assert_active_tab(app, "home")
        self.assertEqual(app._query_text.get(), "9.9.9.9")
        app.quit()

    def test_scanner_cancels_active_worker_on_theme_change_and_exit(self):
        app = self.start_tab_app()

        def scan(_ips, _key, *, cancel_event, **_options):
            cancel_event.wait(3)
            return {"entries": [], "summary": summarize_scan([])}

        with patch("dkly_ip.ui.pages.scanner.scan_ips_batch", side_effect=scan):
            for finish in (app.cycle_theme, app.quit):
                with self.subTest(action=finish.__name__):
                    app.open_bulk()
                    old = app._tabs["scan"]
                    old.entry.insert("1.0", "8.8.8.8")
                    old.go_btn.invoke()
                    event = old.cancel_event
                    self.assertFalse(event.is_set())
                    with patch.object(old, "cancel_active", wraps=old.cancel_active) as cancel:
                        finish()
                    cancel.assert_called_once_with()
                    self.assertTrue(event.is_set())
                    self.assertFalse(old.frame.children)

    def test_guard_trust_show_remove_and_persist_whitelist(self):
        app = self.start_tab_app(web_guard_enabled=True)
        host = "alert.example"
        app._web_recent.append({"host": host, "level": "risk", "label": "高危网页",
                                "score": 100, "time": time.time()})
        app.open_web_guard()
        tab = app._tabs["guard"]
        self.assertIn(host, tab.rows.get(0))
        tab.rows.selection_set(0)
        self.find_widget(tab.frame, tk.Button, "信任选中域名").invoke()
        self.assertEqual(config.load_config()["web_guard_whitelist"], [host])
        app.switch_tab("home")
        app.open_web_guard()
        self.assertEqual(tab.wl_list.get(0, "end"), (host,))
        self.assertEqual(tab.wl_title.cget("text"), "已信任白名单 (1)")
        self.assertIn(host, tab.rows.get(0))
        tab.wl_list.selection_set(0)
        self.find_widget(tab.frame, tk.Button, "移除选中").invoke()
        self.assertEqual(config.load_config()["web_guard_whitelist"], [])
        self.assertEqual(tab.wl_list.size(), 0)
        self.assertEqual(tab.wl_title.cget("text"), "已信任白名单 (0)")
        app.quit()

    def test_history_live_search_click_and_persistent_clear(self):
        config.save_history([{"query": "8.8.8.8", "kind": "ip", "summary": "US / Test"},
                             {"query": "sample.example", "kind": "dns", "summary": "Test DNS"}])
        app = self.start_tab_app()
        app.open_history()
        tab = app._tabs["history"]
        self.assertEqual(tab.lb.size(), 2)
        search = self.find_widget(tab.frame, tk.Entry)
        search.insert(0, "nonexistent")
        self.assertEqual(tab.visible, [])
        self.assertIn("没有匹配", tab.lb.get(0))
        search.delete(0, "end")
        search.insert(0, "SAMPLE")
        self.assertEqual(tab.lb.size(), 1)
        self.assertIn("sample.example", tab.lb.get(0))
        app.root.update()
        tab.lb.selection_set(0)
        with patch.object(app, "run_query") as query:
            tab.lb.event_generate("<ButtonRelease-1>", x=10, y=5)
            query.assert_called_once_with()
        self.assert_active_tab(app, "home")
        self.assertEqual(app._query_text.get(), "sample.example")
        app.open_history()
        clear = self.find_widget(tab.frame, tk.Button, "清空历史")
        with patch("dkly_ip.ui.main_window.save_history", side_effect=OSError("offline fixture")):
            clear.invoke()
        self.assertEqual(len(config.load_history()), 2)
        self.assertEqual(tab.lb.size(), 1)
        self.assertIn("历史保存失败", app.status.cget("text"))
        clear.invoke()
        self.assertEqual(config.load_history(), [])
        self.assertEqual(app.history, [])
        self.assertIn("还没有查询记录", tab.lb.get(0))
        app.quit()

    def test_minimized_start_uses_tray_and_forwarded_launch_restores_window(self):
        app = self.start_tab_app(tray_active=True, onboarding_done=False)
        with patch.object(app, "open_guide") as guide, patch.object(app.root, "after", wraps=app.root.after) as after:
            app.handle_launch(["--minimized"], initial=True)
            app.root.update()
            self.assertEqual(app.root.state(), "withdrawn")
            app.handle_launch([], activate=True)
            app.root.update()
            self.assertEqual(app.root.state(), "normal")
            self.assertTrue(app.body.winfo_ismapped())
            guide.assert_not_called()
            self.assertFalse(any(guide in args for args, _ in after.call_args_list))
        app.quit()

    def test_minimized_start_without_tray_restores_window(self):
        app = self.start_tab_app(onboarding_done=False)
        app.root.withdraw()
        app.root.update()
        with patch.object(app.root, "deiconify", wraps=app.root.deiconify) as restore:
            app.handle_launch(["--minimized"], initial=True)
            restore.assert_called_once_with()
        app.root.update()
        self.assertEqual(app.root.state(), "normal")
        self.assertTrue(app.body.winfo_ismapped())
        self.assertIsNone(self.find_widget(app.root, tk.Toplevel))
        app.quit()

    def test_autostart_checkbox_enables_silent_option_and_saves_registry_arguments(self):
        app = self.start_tab_app(autostart_minimized=False)
        app.open_settings()
        tab = app._tabs["settings"]
        auto = self.find_widget(tab.frame, tk.Checkbutton, "开机自动启动 PureIP")
        silent = self.find_widget(tab.frame, tk.Checkbutton, "开机时静默隐藏到托盘")
        save = self.find_widget(tab.frame, tk.Button, "保存")
        self.assertEqual(silent.cget("state"), "disabled")
        with patch("dkly_ip.ui.pages.settings.set_autostart", return_value=True) as set_autostart:
            save.invoke()
            set_autostart.assert_not_called()
            auto.invoke()
            self.assertEqual(silent.cget("state"), "normal")
            save.invoke()
            silent.invoke()
            save.invoke()
            self.assertTrue(config.load_config()["autostart_minimized"])
            auto.invoke()
            self.assertEqual(silent.cget("state"), "disabled")
            save.invoke()
            self.assertEqual(set_autostart.call_args_list, [
                call(True, minimized=False), call(True, minimized=True), call(False, minimized=True),
            ])
        app.quit()

    def test_windows_legacy_key_migration_settings_save_and_restart(self):
        key = "fake-legacy-key"
        self.path.parent.mkdir()
        self.path.write_text(json.dumps({
            "api_key": key, "clipboard_hint": False, "global_hotkey": False,
        }), encoding="utf-8")
        app = self.start_app()
        app.open_settings()
        dialog = app._tabs["settings"].frame
        self.assertEqual(self.find_widget(dialog, tk.Entry).get(), key)
        self.find_widget(dialog, tk.Button, "保存").invoke()
        raw = self.path.read_text(encoding="utf-8")
        self.assertIn("api_key_dpapi", json.loads(raw))
        self.assertNotIn("api_key", json.loads(raw))
        self.assertNotIn(key, raw)
        app.quit()

        restarted = self.start_app()
        restarted.open_settings()
        self.assertEqual(self.find_widget(restarted._tabs["settings"].frame, tk.Entry).get(), key)
        restarted.quit()
        self.assertFalse((self.path.parent / "error.log").exists())

    @patch.object(win_hotkey, "VIRTUAL_KEY", 0x87)  # F24, reserve the user's actual shortcut.
    def test_windows_hotkey_settings_apply_immediately_and_quit_releases_registration(self):
        config.save_config({"clipboard_hint": False})
        app = self.start_app()
        self.wait_for(app.root, lambda: app._hotkey.active)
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
            dialog = app._tabs["settings"].frame
            toggle = self.find_widget(dialog, tk.Checkbutton, "全局快捷键 (Ctrl+Alt+I)")
            toggle.invoke()
            self.find_widget(dialog, tk.Button, "保存").invoke()
            self.assertIs(config.load_config()["global_hotkey"], enabled)
            if enabled:
                self.wait_for(app.root, lambda: app._hotkey.active)
            self.assertEqual(competitor.start(), not enabled)
            competitor.stop()

        app.quit()
        self.assertFalse(app._hotkey._thread.is_alive())
        self.assertTrue(competitor.start(), "退出后应立即释放快捷键")
        conflicting = self.start_app()
        self.wait_for(conflicting.root, lambda: "已被占用" in conflicting.status.cget("text"))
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
        dialog = app._tabs["settings"].frame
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
        evidence = dict(build_reputation(info, dnsbl=_dnsbl_summary(5, ("Spamhaus", "PSBL"))),
                        ptr="ec2-52-198-73-11.compute.amazonaws.com", ptr_type="datacenter")
        env = check_environment(info, local_offset=0, sys_locale="en-US")
        score = assess_ip(info, env, evidence)
        completed = {"risk": score, "reputation": evidence, "env": env, "probes": []}
        with patch("dkly_ip.ui.pages.diagnostics.run_full_diagnostics", return_value=completed):
            app.open_diagnostics()
            dialog = app._tabs["diag"].frame
            copy = self.find_widget(dialog, tk.Button, "复制报告")
            deadline = time.monotonic() + 2
            while str(copy.cget("state")) == "disabled" and time.monotonic() < deadline:
                app.root.update()
                time.sleep(0.02)
            app.root.update()
        self.assertEqual(str(copy.cget("state")), "normal")
        self.assertTrue(copy.winfo_ismapped())
        canvas = self.find_widget(dialog, tk.Canvas)
        self.assertIsNotNone(canvas)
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
        with patch("dkly_ip.ui.home_view.analyze_url", return_value=fixture) as analyze:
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
        settings = app._tabs["settings"].frame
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
        with patch("dkly_ip.ui.pages.settings.is_autostart_enabled", return_value=False):
            app.open_settings()
            dialog = app._tabs["settings"].frame
            app.root.update()
            summary = next(text for text in self.labels(dialog) if "带 Key 模式" in text)
            for phrase in ("快捷键已关闭", "护盾已暂停", "白名单 1", "开机自启：关"):
                self.assertIn(phrase, summary)
            canvas = self.find_widget(dialog, tk.Canvas)
            self.assertIsNotNone(canvas)
            for name in ("保存", "恢复默认"):
                action = self.find_widget(dialog, tk.Button, name)
                self.assertTrue(action.winfo_ismapped())
            cache = self.find_widget(dialog, tk.Button, "清缓存")
            with patch("dkly_ip.ui.pages.settings.clear_all_caches") as clear:
                cache.invoke()
                clear.assert_called_once()
            self.assertTrue(any("已清空" in label for label in self.labels(dialog)))

            self.find_widget(dialog, tk.Radiobutton, THEMES["snow"]["name"]).invoke()
            self.find_widget(dialog, tk.Button, "保存").invoke()
            self.assertEqual(app.theme_id, "snow")
            self.assertEqual(app.root.cget("bg"), THEMES["snow"]["bg"])
            self.assertEqual(config.load_config()["theme"], "snow")

            app.open_settings()
            dialog = app._tabs["settings"].frame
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
        with patch("dkly_ip.ui.desktop_services.check_for_update", return_value=UPDATE) as check, \
                patch.object(app._tray, "notify") as notify:
            self.startup_check_now(app)
            self.wait_for(app.root, lambda: notify.called)
            self.assertEqual(app.btn_update.cget("text"), "↑ v2.8.0")
            self.assertTrue(app.btn_update.winfo_ismapped())
            self.assertIn("v2.8.0", notify.call_args.args[0])
            check.assert_called_once()
        app.open_update_dialog(app._latest_update)
        dialog = app._tabs["settings"].frame
        self.find_widget(dialog, tk.Button, "忽略此版").invoke()
        app.root.update()
        self.assertEqual(config.load_config()["ignored_update_version"], "2.8.0")
        self.assertFalse(app.btn_update.winfo_ismapped())
        self.assertIsNone(app._latest_update)
        app.quit()

        restarted = self.start_app()
        with patch("dkly_ip.ui.desktop_services.check_for_update", return_value=UPDATE), \
                patch.object(restarted, "_show_update_badge", wraps=restarted._show_update_badge) as badge, \
                patch.object(restarted._tray, "notify") as notify, \
                patch("dkly_ip.ui.desktop_services.run_background", side_effect=lambda _r, _w, work, done: done(work(), None)):
            self.startup_check_now(restarted)
            self.wait_for(restarted.root, lambda: restarted._update_job is None)
            badge.assert_not_called()
            notify.assert_not_called()
            self.assertFalse(restarted.btn_update.winfo_ismapped())
        restarted.quit()

    def test_update_cancel_button_and_window_close_signal_transfer(self):
        config.save_config({"global_hotkey": False, "web_guard_enabled": False})
        app = self.start_app()
        started, stopped = threading.Event(), threading.Event()

        def download(_url, _path, *, cancel_event, **_options):
            started.set()
            if cancel_event.wait(2):
                stopped.set()
            raise UpdateCancelled("已取消下载")

        with patch("dkly_ip.ui.pages.settings.running_executable", return_value=None), \
                patch("dkly_ip.ui.pages.settings.filedialog.asksaveasfilename", return_value=str(self.path.parent / "new.exe")), \
                patch("dkly_ip.ui.pages.settings.download_release_asset", side_effect=download):
            app.open_update_dialog(UPDATE)
            dialog = app._tabs["settings"].frame
            self.find_widget(dialog, tk.Button, "下载新版 EXE").invoke()
            self.wait_for(app.root, started.is_set)
            cancel = self.find_widget(dialog, tk.Button, "取消下载")
            cancel.invoke()
            self.wait_for(app.root, stopped.is_set)
            self.wait_for(app.root, lambda: "已取消下载" in self.labels(dialog))
            started.clear()
            stopped.clear()
            self.find_widget(dialog, tk.Button, "下载新版 EXE").invoke()
            self.assertTrue(started.wait(1))
            app.quit()
            self.assertTrue(stopped.wait(1))

    def test_update_install_handoff_and_unwritable_directory_offers_save_as(self):
        config.save_config({"global_hotkey": False, "web_guard_enabled": False})
        app = self.start_app()
        executable = str(self.path.parent / "PureIP.exe")
        staged = str(self.path.parent / "pureip-update-test.exe.new")
        with patch("dkly_ip.ui.pages.settings.running_executable", return_value=executable), \
                patch("dkly_ip.ui.pages.settings.stage_release_asset", return_value=staged) as stage, \
                patch("dkly_ip.ui.pages.settings.launch_windows_update") as launch, \
                patch.object(app, "quit") as quit_app:
            app.open_update_dialog(UPDATE)
            dialog = app._tabs["settings"].frame
            self.assertIsNotNone(self.find_widget(dialog, tk.Button, "仅下载"))
            self.find_widget(dialog, tk.Button, "一键更新并重启").invoke()
            self.wait_for(app.root, lambda: quit_app.called)
            self.assertEqual(stage.call_args.args, (UPDATE["download_url"], executable))
            launch.assert_called_once_with(executable, staged)
            quit_app.assert_called_once()

        with patch("dkly_ip.ui.pages.settings.running_executable", return_value=executable), \
                patch("dkly_ip.ui.pages.settings.stage_release_asset", side_effect=UpdateDestinationError), \
                patch("dkly_ip.ui.pages.settings.filedialog.asksaveasfilename", return_value="") as save_as, \
                patch("dkly_ip.ui.pages.settings.launch_windows_update") as launch:
            app._rebuild_tabs_for_theme()
            app.open_update_dialog(UPDATE)
            dialog = app._tabs["settings"].frame
            self.find_widget(dialog, tk.Button, "一键更新并重启").invoke()
            self.wait_for(app.root, lambda: save_as.called)
            launch.assert_not_called()
        app.quit()
