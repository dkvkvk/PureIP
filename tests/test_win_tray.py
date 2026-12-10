import ctypes
import importlib
import os
import unittest
from unittest.mock import Mock, patch

from dkly_ip import win_tray
from dkly_ip.status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN


class TrayTests(unittest.TestCase):
    def test_resolve_icon_path_finds_status_and_default_icons(self):
        for level in (None, STATUS_CLEAN, STATUS_WARN, STATUS_RISK):
            path = win_tray.resolve_icon_path(level)
            self.assertTrue(path and os.path.isfile(path), "missing icon for %r" % (level,))

    def test_carbon_pack_has_window_and_all_five_status_icons(self):
        for level, name in ((None, "master"), (STATUS_IDLE, "idle"), (STATUS_BUSY, "busy"),
                            (STATUS_CLEAN, "clean"), (STATUS_WARN, "warn"), (STATUS_RISK, "risk")):
            with self.subTest(level=level):
                icon = win_tray.resolve_icon_path(level, pack="carbon")
                self.assertEqual(os.path.basename(icon), "icon_%s.ico" % name)
                self.assertEqual(os.path.basename(os.path.dirname(icon)), "carbon")

    def test_unknown_pack_falls_back_to_open_orbit(self):
        normal = win_tray.resolve_icon_path(STATUS_RISK)
        self.assertEqual(win_tray.resolve_icon_path(STATUS_RISK, pack="unknown"), normal)

    def test_icon_cache_distinguishes_packs_and_reuses_handles(self):
        tray = win_tray.SystemTray()
        api = Mock()
        api.load_image.side_effect = (101, 201)
        self.assertEqual(tray._load_icon(api, STATUS_CLEAN), 101)
        tray.set_icon_pack("carbon")
        self.assertEqual(tray._load_icon(api, STATUS_CLEAN), 201)
        tray.set_icon_pack()
        self.assertEqual(tray._load_icon(api, STATUS_CLEAN), 101)
        self.assertEqual(api.load_image.call_count, 2)
        self.assertEqual(tray._owned_icons, [101, 201])

    def test_pack_change_publishes_an_update_without_restarting_active_tray(self):
        tray = win_tray.SystemTray()
        tray._thread = Mock()
        tray._started = True
        with patch.object(tray, "_wake") as wake:
            tray.set_icon_pack("carbon")
            tray.set_icon_pack("carbon")
        self.assertEqual(tray._pending.get_nowait()[0], "update")
        self.assertTrue(tray._pending.empty())
        wake.assert_called_once_with()

    def test_pending_tray_updates_stay_bounded_if_windows_is_busy(self):
        tray = win_tray.SystemTray()
        tray._thread = Mock()
        tray._started = True
        with patch.object(tray, "_wake"):
            for index in range(100):
                tray.update(STATUS_CLEAN, str(index))
        self.assertEqual(tray._pending.qsize(), 32)
        self.assertEqual(tray._tooltip, "99")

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
