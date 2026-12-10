import sys
import types
import unittest
from unittest.mock import patch

from dkly_ip import autostart


class _FakeRegKey:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class AutostartTests(unittest.TestCase):
    def test_launch_command_frozen_and_minimized(self):
        with patch.object(sys, "frozen", True, create=True), \
                patch.object(sys, "executable", r"D:\PureIP\PureIP.exe"):
            self.assertEqual(autostart.launch_command(False), r'"D:\PureIP\PureIP.exe"')
            self.assertEqual(autostart.launch_command(True), r'"D:\PureIP\PureIP.exe" --minimized')

    def test_set_and_query_autostart_with_mocked_winreg(self):
        store = {}
        fake_winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER=object(),
            KEY_READ=1,
            KEY_SET_VALUE=2,
            REG_SZ=1,
            OpenKey=lambda root, path, reserved, access: _FakeRegKey(store),
            SetValueEx=lambda key, name, reserved, rtype, val: key.store.__setitem__(name, val),
            QueryValueEx=lambda key, name: (key.store[name], 1) if name in key.store else (_ for _ in ()).throw(FileNotFoundError()),
            DeleteValue=lambda key, name: key.store.pop(name) if name in key.store else (_ for _ in ()).throw(FileNotFoundError()),
        )
        with patch.object(autostart, "SUPPORTED", True), \
                patch.dict(sys.modules, {"winreg": fake_winreg}), \
                patch.object(sys, "frozen", True, create=True), \
                patch.object(sys, "executable", r"D:\PureIP\PureIP.exe"):
            self.assertFalse(autostart.is_autostart_enabled())
            self.assertFalse(autostart.is_autostart_minimized())

            self.assertTrue(autostart.set_autostart(True, minimized=True))
            self.assertTrue(autostart.is_autostart_enabled())
            self.assertTrue(autostart.is_autostart_minimized())
            self.assertEqual(store[autostart.VALUE_NAME], r'"D:\PureIP\PureIP.exe" --minimized')

            self.assertTrue(autostart.set_autostart(True, minimized=False))
            self.assertTrue(autostart.is_autostart_enabled())
            self.assertFalse(autostart.is_autostart_minimized())
            self.assertEqual(store[autostart.VALUE_NAME], r'"D:\PureIP\PureIP.exe"')

            self.assertTrue(autostart.set_autostart(False))
            self.assertFalse(autostart.is_autostart_enabled())
            self.assertFalse(autostart.is_autostart_minimized())


if __name__ == "__main__":
    unittest.main()
