import ctypes
import importlib
import os
import unittest
from unittest.mock import patch

from dkly_ip import win_tray
from dkly_ip.status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN


class TrayTests(unittest.TestCase):
    def test_resolve_icon_path_finds_status_and_default_icons(self):
        for level in (None, STATUS_CLEAN, STATUS_WARN, STATUS_RISK):
            path = win_tray.resolve_icon_path(level)
            self.assertTrue(path and os.path.isfile(path), "missing icon for %r" % (level,))

    def test_non_windows_tray_is_safe_noop(self):
        with patch.object(win_tray, "SUPPORTED", False):
            tray = win_tray.SystemTray()
            self.assertFalse(tray.start())
            self.assertFalse(tray.active)
            tray.update(STATUS_CLEAN, "ok")
            tray.notify("title", "msg", STATUS_RISK)
            tray.stop()

    def test_module_imports_without_wintypes(self):
        with patch.object(ctypes, "wintypes", None, create=True):
            reloaded = importlib.reload(win_tray)
            self.assertIsNotNone(reloaded.SystemTray)
        importlib.reload(win_tray)

    def test_emit_delivers_actions_to_queue_and_callback(self):
        received = []
        tray = win_tray.SystemTray(on_action=received.append)
        tray._emit("show")
        tray._emit("check_self")
        self.assertEqual(received, ["show", "check_self"])
        self.assertEqual(tray.actions.get_nowait(), "show")
        self.assertEqual(tray.actions.get_nowait(), "check_self")
