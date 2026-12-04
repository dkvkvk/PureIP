import json
import os
import socket
import tempfile
import threading
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from dkly_ip import app, instance


class InstanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.descriptor = self.directory / "instance.json"

    def new_instance(self, directory=None):
        item = instance.Instance(directory or self.directory)
        self.addCleanup(item.close)
        return item

    def read_descriptor(self):
        return json.loads(self.descriptor.read_text(encoding="utf-8"))

    def test_primary_listens_secondary_forwards_and_close_removes_descriptor(self):
        primary = self.new_instance()
        secondary = self.new_instance()
        self.assertTrue(primary.start([]))
        info = self.read_descriptor()
        self.assertGreater(info["port"], 0)
        self.assertEqual(primary._server.getsockname(), ("127.0.0.1", info["port"]))
        args = ["1.1.1.1", "--history", "--bulk", "--help-window"]
        self.assertFalse(secondary.start(args))
        self.assertEqual(primary.requests.get(timeout=1), args)
        secondary.close()
        self.assertTrue(self.descriptor.exists())
        primary.close()
        self.assertFalse(self.descriptor.exists())

    def test_rejects_wrong_tokens_and_malformed_messages_and_keeps_listening(self):
        primary = self.new_instance()
        self.assertTrue(primary.start([]))
        info = self.read_descriptor()
        messages = [
            b"not json\n",
            b"[" * 1200 + b"]" * 1200 + b"\n",
            ("x" * instance.MAX_MESSAGE_BYTES + "\n").encode("ascii"),
            (json.dumps({"token": info["token"], "argv": [123]}) + "\n").encode("ascii"),
        ]
        for token in ("wrong", "错误"):
            messages.append((json.dumps({"token": token, "argv": ["--bulk"]}) + "\n").encode("ascii"))
        for message in messages:
            with socket.create_connection(("127.0.0.1", info["port"]), timeout=2) as connection:
                connection.sendall(message)
                try:
                    response = connection.recv(20)
                except ConnectionResetError:
                    response = b""
                self.assertEqual(response, b"")
        self.assertTrue(primary.requests.empty())
        self.assertFalse(self.new_instance().start(["--help-window"]))
        self.assertEqual(primary.requests.get(timeout=1), ["--help-window"])

    def test_replaces_crashed_instances_stale_descriptor(self):
        with socket.socket() as stale:
            stale.bind(("127.0.0.1", 0))
            port = stale.getsockname()[1]
        self.descriptor.write_text(json.dumps({"port": port, "token": "stale"}),
                                   encoding="utf-8")
        primary = self.new_instance()
        self.assertTrue(primary.start([]))
        self.assertNotEqual(self.read_descriptor()["token"], "stale")
        self.assertFalse(self.new_instance().start([]))
        self.assertEqual(primary.requests.get(timeout=1), [])

    def test_same_profile_path_alias_shares_lock_but_different_profile_can_start(self):
        primary = self.new_instance()
        self.assertTrue(primary.start([]))
        alias = os.path.join(self.directory, ".", "child", "..")
        self.assertFalse(self.new_instance(alias).start([]))
        self.assertTrue(self.new_instance(self.directory / "different-profile").start([]))

    def test_simultaneous_starts_choose_one_primary(self):
        launches = [self.new_instance(), self.new_instance()]
        barrier = threading.Barrier(2)

        def start(index):
            barrier.wait(timeout=2)
            return launches[index].start([str(index)])

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(start, range(2)))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(launches[results.index(True)].requests.get(timeout=1),
                         [str(results.index(False))])

    def test_unreachable_descriptor_never_overrides_a_held_lock(self):
        primary = self.new_instance()
        self.assertTrue(primary.start([]))
        original = self.read_descriptor()
        self.descriptor.write_text("{}", encoding="utf-8")
        with patch.object(instance, "START_TIMEOUT", 0.15):
            with self.assertRaises(instance.InstanceError):
                self.new_instance().start(["--bulk"])
        self.assertEqual(self.read_descriptor(), {})
        self.descriptor.write_text(json.dumps(original), encoding="utf-8")
        self.assertFalse(self.new_instance().start(["--history"]))
        self.assertEqual(primary.requests.get(timeout=1), ["--history"])


class StartupTests(unittest.TestCase):
    @patch.object(app, "Instance")
    @patch.object(app, "selftest", return_value=0)
    def test_non_gui_cli_options_skip_instance_lock(self, selftest, lock):
        with redirect_stdout(StringIO()) as stdout:
            self.assertEqual(app.main(["ip_terminal.py", "--version"]), 0)
        self.assertEqual(stdout.getvalue().strip(), app.__version__)
        self.assertEqual(app.main(["ip_terminal.py", "--selftest", "1.1.1.1"]), 0)
        selftest.assert_called_once_with(["1.1.1.1"])
        lock.assert_not_called()

    def test_forwarded_query_waits_for_busy_window_and_dialog_flags_are_dispatched(self):
        window = app.App.__new__(app.App)
        window.busy = True
        window._launch_queries = deque()
        window._query_text = Mock()
        window.activate = Mock()
        window.run_query = Mock()
        window.open_bulk = Mock()
        window.open_help = Mock()
        window.open_history = Mock()
        window.handle_launch(["1.1.1.1", "--bulk", "--history", "--help-window"], activate=True)
        window.activate.assert_called_once_with()
        window.open_bulk.assert_called_once_with()
        window.open_history.assert_called_once_with()
        window.open_help.assert_called_once_with()
        window.run_query.assert_not_called()
        window.busy = False
        window._run_next_launch_query()
        window._query_text.set.assert_called_once_with("1.1.1.1")
        window.run_query.assert_called_once_with()
