import unittest
from unittest.mock import Mock, patch

from dkly_ip import win_browser_monitor as monitor


class BrowserMonitorTests(unittest.TestCase):
    def test_non_windows_is_safe_no_op(self):
        callback = Mock()
        watcher = monitor.BrowserMonitor(callback)
        with patch.object(monitor, "SUPPORTED", False), patch.object(monitor, "_WindowsBrowser") as native:
            watcher.configure(True, ["example.com"])
            self.assertFalse(watcher.active)
            self.assertIsNone(watcher._thread)
            watcher.close()
        native.assert_not_called()
        callback.assert_not_called()

    def test_matches_executable_basename_case_insensitively(self):
        for executable in ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "vivaldi.exe",
                           "opera.exe", "tabbit.exe", "360chrome.exe", "360se.exe", "qqbrowser.exe",
                           "quark.exe", "arc.exe"):
            self.assertTrue(monitor.is_browser("C:\\Browser\\" + executable.upper()))
        self.assertFalse(monitor.is_browser("browser-chrome.exe"))
        self.assertFalse(monitor.is_browser("chrome.exe.bak"))

    def test_ignores_internal_protocols_private_and_trusted_hosts(self):
        for url in ("chrome://settings", "edge://flags", "about:blank", "file:///a.txt",
                    "http://localhost", "https://192.168.1.1", "https://[::1]", "http://198.18.0.15",
                    "search words", "https://login.trusted.example"):
            self.assertIsNone(monitor.monitor_target(url, ("trusted.example",)))
        self.assertEqual(monitor.monitor_target("example.net/foo"), ("https://example.net/foo", False))
        self.assertEqual(monitor.monitor_target("http://example.net/"), ("http://example.net/", True))

    def test_only_changed_supported_foreground_window_dispatches(self):
        callback, backend = Mock(), Mock()
        watcher = monitor.BrowserMonitor(callback)
        watcher._enabled = True
        backend.foreground.side_effect = [(1, "chrome.exe", "first"), (1, "chrome.exe", "first"),
                                         (2, "editor.exe", "second"), (3, "tabbit.exe", "third")]
        backend.read_url.side_effect = ["https://site.example/path?private=1", ""]
        result = {"host": "site.example", "level": "clean", "label": "暂无风险信号", "score": 0}
        previous = None
        for _ in range(4):
            previous = watcher._inspect(backend, previous, 0, ())
        self.assertEqual(backend.read_url.call_count, 2)
        target = watcher._targets.get_nowait()
        watcher._targets = Mock()
        watcher._targets.get.side_effect = [target, None]
        with patch.object(monitor, "analyze_url", return_value=result) as analyze:
            watcher._analyze()
        analyze.assert_called_once_with("https://site.example/path?private=1", check_tls=True)
        row = callback.call_args.args[0]
        self.assertEqual(set(row), {"host", "level", "label", "score", "alert", "time"})
        self.assertFalse(row["alert"])
        self.assertNotIn("private", str(row))

    def test_risk_cooldown_is_per_domain_and_pause_drops_stale_results(self):
        callback = Mock()
        watcher = monitor.BrowserMonitor(callback)
        watcher._enabled = True
        result = {"host": "site.example", "level": "warn", "label": "可疑网页", "score": 30}
        with patch.object(monitor.time, "monotonic", side_effect=[10, 100, 101, 610, 611]):
            watcher._dispatch(result, 0)
            watcher._dispatch(result, 0)
            watcher._dispatch(dict(result, host="other.example"), 0)
            watcher._dispatch(result, 0)
            watcher.close()
            watcher._dispatch(result, 0)
        self.assertEqual([call.args[0]["alert"] for call in callback.call_args_list], [True, False, True, True])
