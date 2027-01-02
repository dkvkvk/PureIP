"""Browser handoff, exercised with in-memory HTTP messages and a stub browser."""

import io
import json
import shutil
import subprocess
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from dkly_ip import claude_browser as browser

PAGE = Path(__file__).resolve().parents[1] / "assets" / "claude_network.html"
REPORT = dict(state="complete", v4="8.8.8.8", v6="2606:4700:4700::1111",
              host=["192.168.1.4"], srflx=["8.8.8.8"], masked=True)


class FakeConnection:
    def __init__(self, message):
        self.message = message
        self.sent = b""

    def makefile(self, *args):
        return io.BytesIO(self.message)

    def sendall(self, data):
        self.sent += bytes(data)


class ClaudeBrowserTests(unittest.TestCase):
    def setUp(self):
        self.server = SimpleNamespace(host="127.0.0.1:12345", page=b"local test",
                                      path="/one-time", served=False, result=None)
        self.no_network = patch("socket.socket", side_effect=AssertionError("network not allowed"))
        self.no_network.start()
        self.addCleanup(self.no_network.stop)

    def send(self, method, path=None, raw=None, **overrides):
        raw = json.dumps(REPORT).encode() if raw is None and method == "POST" else (raw or b"")
        headers = {"Host": self.server.host, "Origin": "http://" + self.server.host,
                   "Content-Type": "application/json", "Content-Length": len(raw)}
        headers.update(overrides)
        text = "%s %s HTTP/1.1\r\n" % (method, path or self.server.path)
        text += "".join("%s: %s\r\n" % pair for pair in headers.items() if pair[1] is not None)
        conn = FakeConnection((text + "\r\n").encode() + raw)
        browser._Handler(conn, ("127.0.0.1", 50000), self.server)
        return conn.sent

    def test_loopback_page_one_use_exact_origin_and_no_candidate_echo(self):
        self.assertIn(b"403", self.send("POST"))
        for path in ("/", "/wrong", "/one-time?other=1", "/favicon.ico"):
            self.assertIn(b"404", self.send("GET", path))
        self.assertIn(b"404", self.send("GET", Host="elsewhere.test:12345"))
        answer = self.send("GET")
        self.assertIn(b"200 OK", answer)
        self.assertIn(b"Cache-Control: no-store", answer)
        self.assertIn(b"Referrer-Policy: no-referrer", answer)
        self.assertIn(b"frame-ancestors 'none'", answer)
        self.assertNotIn(b"Access-Control-Allow-Origin", answer)
        self.assertTrue(answer.endswith(self.server.page))
        self.assertIn(b"404", self.send("GET"))
        for headers in ({"Host": "example.test"}, {"Origin": "null"}, {"Origin": None},
                        {"Origin": "http://127.0.0.1:9999"}, {"Content-Type": "text/plain"},
                        {"Transfer-Encoding": "chunked"}, {"Host": self.server.host + "\r\nHost: x"}):
            self.assertIn(b"403", self.send("POST", **headers))
        self.assertIn(b"403", self.send("POST", "/other"))
        self.assertIsNone(self.server.result)
        accepted = self.send("POST")
        self.assertIn(b"204 No Content", accepted)
        self.assertNotIn(b"8.8.8.8", accepted)
        self.assertEqual(self.server.result, browser.parse_sample(REPORT))
        self.assertIn(b"403", self.send("POST"))

    def test_corrupt_large_and_incomplete_return_do_not_end_session(self):
        self.server.served = True
        for size in ("-1", "no", "99999", None, "1800", "5\r\nContent-Length: 5"):
            self.assertIn(b"400", self.send("POST", **{"Content-Length": size}))
        self.assertIn(b"413", self.send("POST", raw=b"x" * 2049))
        for raw in (b"{", b"\xff", b"[]", b"null", b"[" * 1500):
            self.assertIn(b"400", self.send("POST", raw=raw))
        self.assertIsNone(self.server.result)
        self.assertIn(b"204", self.send("POST"))

    def test_parse_only_normalized_addresses_with_bounded_size(self):
        got = browser.parse_sample(dict(REPORT, host=["::ffff:192.168.0.2", "2606:4700:4700::1111"],
                                        srflx=["::ffff:8.8.8.8", "8.8.8.8"]))
        self.assertTrue(got.local)
        self.assertEqual(got.candidates, ("2606:4700:4700::1111", "8.8.8.8"))
        self.assertEqual(got.https, ("8.8.8.8", "2606:4700:4700::1111"))
        self.assertNotIn("8.8.8.8", repr(got))
        for changes in ({"host": "8.8.8.8"}, {"host": ["192.168.2.4"] * 17},
                        {"host": ["example.com"]}, {"host": ["fe80::1%2"]}, {"srflx": ["::"]},
                        {"srflx": ["224.0.0.1"]}, {"srflx": [1]}, {"v6": "127.0.0.1"},
                        {"v4": "198.18.0.2"}, {"v4": "2606:4700:4700::1111"},
                        {"masked": 1}, {"sdp": "invalid"}, {"state": "passed"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                browser.parse_sample(dict(REPORT, **changes))

    def test_session_uses_loopback_random_port_and_closes_on_result_or_timeout(self):
        cancel = threading.Event()
        with patch.object(browser, "_LocalServer") as server, \
                patch("webbrowser.open", return_value=True) as launch, \
                patch("secrets.token_urlsafe", return_value="unique") as token:
            listener = server.return_value.__enter__.return_value
            listener.server_address = ("127.0.0.1", 51234)
            listener.handle_request.side_effect = lambda: setattr(listener, "result", browser.parse_sample(REPORT))
            result = browser.check_browser(PAGE, cancel)
            server.assert_called_once_with(("127.0.0.1", 0), browser._Handler)
            launch.assert_called_once_with("http://127.0.0.1:51234/unique")
            token.assert_called_once_with(24)
            self.assertEqual(result, browser.parse_sample(REPORT))
            self.assertEqual(listener.page, PAGE.read_bytes())
            self.assertEqual(browser.check_browser(PAGE, cancel, timeout=0).state, "timeout")
            launch.return_value = False
            self.assertEqual(browser.check_browser(PAGE, cancel).state, "unavailable")
            self.assertEqual(server.return_value.__exit__.call_count, 3)
            cancel.set()
            self.assertEqual(browser.check_browser(PAGE, cancel).state, "unavailable")
            self.assertEqual(launch.call_count, 3)

    def test_early_close_and_unavailable_browser_do_not_throw(self):
        cancel = threading.Event()
        with patch.object(browser, "_LocalServer") as server, patch("webbrowser.open") as launch:
            self.assertEqual(browser.check_browser("", cancel).state, "unavailable")
            server.side_effect = OSError()
            self.assertEqual(browser.check_browser(PAGE, cancel).state, "unavailable")
            launch.assert_not_called()
            server.side_effect = None
            listener = server.return_value.__enter__.return_value
            listener.server_address = ("127.0.0.1", 12345)
            launch.side_effect = browser.webbrowser.Error()
            self.assertEqual(browser.check_browser(PAGE, cancel).state, "unavailable")
            launch.side_effect = None
            listener.handle_request.side_effect = cancel.set
            self.assertEqual(browser.check_browser(PAGE, cancel).state, "timeout")
            self.assertTrue(cancel.is_set())
            self.assertEqual(server.return_value.__exit__.call_count, 2)

    def test_no_storage_permissions_or_external_scripts(self):
        html = PAGE.read_text(encoding="utf-8")
        for marker in ("sendBeacon", "getUserMedia", "localStorage", "sessionStorage", "document.cookie",
                       "innerHTML", "<script src", "turn:", "WebSocket", "localDescription.sdp"):
            self.assertNotIn(marker, html)
        self.assertIn("credentials:'omit'", html)
        self.assertIn("mode:'same-origin'", html)

    @unittest.skipUnless(shutil.which("node"), "Node.js not available")
    def test_browser_script_offline(self):
        subprocess.run([shutil.which("node"), str(Path(__file__).with_name("claude_browser_offline.js")),
                        str(PAGE)], check=True, timeout=10)
