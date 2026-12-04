import queue
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock, patch

from dkly_ip import win_hotkey


class HotkeyTests(unittest.TestCase):
    def test_windows_modules_import_without_wintypes(self):
        # Python 3.8.6 on POSIX does not support importing ctypes.wintypes.
        subprocess.run([sys.executable, "-c",
                        "import sys; sys.modules['ctypes.wintypes'] = None; "
                        "from dkly_ip import app, config, instance, secret, win_hotkey"],
                       check=True, timeout=5)

    @patch.object(win_hotkey, "SUPPORTED", False)
    @patch.object(win_hotkey, "_HotkeyAPI")
    def test_non_windows_does_not_load_win32_apis(self, api):
        hotkey = win_hotkey.GlobalHotkey(Mock())
        self.assertTrue(hotkey.start())
        hotkey.stop()
        api.assert_not_called()

    @patch.object(win_hotkey, "SUPPORTED", True)
    @patch.object(win_hotkey, "_HotkeyAPI")
    def test_hotkey_dispatches_messages_and_can_restart(self, make_api):
        api = make_api.return_value
        messages = queue.Queue()
        received = threading.Event()
        waiting_after_callback = threading.Event()
        api.register.return_value = True
        api.thread_id.return_value = 123

        def get(message, *_):
            if received.is_set():
                waiting_after_callback.set()
            kind, hotkey_id = messages.get(timeout=2)
            message._obj.message = kind
            message._obj.wParam = hotkey_id
            return int(kind != win_hotkey.WM_QUIT)

        api.get.side_effect = get
        api.post.side_effect = lambda _, kind, *_rest: messages.put((kind, 0))
        callback = Mock(side_effect=received.set)
        hotkey = win_hotkey.GlobalHotkey(callback)
        self.addCleanup(hotkey.stop)
        self.assertTrue(hotkey.start())
        self.assertTrue(hotkey.start())
        api.register.assert_called_once_with(None, win_hotkey.HOTKEY_ID,
                                             win_hotkey.MODIFIERS, ord("I"))
        messages.put((win_hotkey.WM_HOTKEY, 99))
        messages.put((win_hotkey.WM_HOTKEY, win_hotkey.HOTKEY_ID))
        self.assertTrue(received.wait(1))
        self.assertTrue(waiting_after_callback.wait(1))
        callback.assert_called_once_with()
        hotkey.stop()
        api.post.assert_called_once_with(123, win_hotkey.WM_QUIT, 0, 0)
        api.unregister.assert_called_once_with(None, win_hotkey.HOTKEY_ID)
        messages = queue.Queue()
        self.assertTrue(hotkey.start())
        hotkey.stop()
        self.assertEqual(api.unregister.call_count, 2)

    @patch.object(win_hotkey, "SUPPORTED", True)
    @patch.object(win_hotkey, "_HotkeyAPI")
    def test_registration_conflict_returns_failure_and_can_retry(self, make_api):
        api = make_api.return_value
        api.register.side_effect = [False, True]
        api.get.return_value = 0
        hotkey = win_hotkey.GlobalHotkey(Mock())
        self.addCleanup(hotkey.stop)
        self.assertFalse(hotkey.start())
        api.get.assert_not_called()
        api.unregister.assert_not_called()

        # Hold the second registration until the main thread observes it.
        stopped = threading.Event()
        api.get.side_effect = lambda *_: 0 if stopped.wait(2) else -1
        api.post.side_effect = lambda *_: stopped.set()
        self.assertTrue(hotkey.start())
        hotkey.stop()
        api.unregister.assert_called_once_with(None, win_hotkey.HOTKEY_ID)
