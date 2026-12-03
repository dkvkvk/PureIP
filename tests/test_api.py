import io
import json
import socket
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from dkly_ip import api
from fixture_data import fixture


class ApiTests(unittest.TestCase):
    def setUp(self):
        http = patch("urllib.request.urlopen")
        self.urlopen = http.start()
        self.addCleanup(http.stop)

    def respond(self, body):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")
        self.urlopen.return_value = io.BytesIO(body)

    def http_error(self, code, body):
        self.urlopen.side_effect = HTTPError(api.HOST, code, "example", None,
                                             io.BytesIO(json.dumps(body).encode("utf-8")))

    def test_keyless_get(self):
        self.respond(fixture("keyless"))
        self.assertEqual(api.lookup_ip("203.0.113.15")["org"], "Example Network")
        request = self.urlopen.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, api.HOST + "/203.0.113.15/json")
        self.assertIsNone(request.get_header("X-api-key"))

    def test_keyed_get(self):
        self.respond(fixture("keyed"))
        self.assertEqual(api.lookup_ip("2001:db8::15", "fake-key")["tz_offset"], 19800)
        request = self.urlopen.call_args.args[0]
        self.assertEqual(request.full_url, api.API + "/?ip=2001%3Adb8%3A%3A15")
        self.assertEqual(request.get_header("X-api-key"), "fake-key")

    def test_dns(self):
        self.respond(fixture("dns"))
        self.assertEqual(api.lookup_dns("example.test")["records"]["AAAA"][0]["ip"], "2001:db8::15")

    def test_http_error_with_json(self):
        self.http_error(403, fixture("error"))
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_ip("", "fake-key")
        self.assertEqual(raised.exception.code, "INVALID_KEY")

    def test_non_json_success_response(self):
        self.respond(b"<html>unexpected</html>")
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_ip("")
        self.assertEqual(raised.exception.code, "BAD_RESPONSE")

    def test_url_error(self):
        self.urlopen.side_effect = URLError("offline")
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_ip("")
        self.assertEqual(raised.exception.code, "NETWORK")

    def test_timeout_produces_api_error(self):
        self.urlopen.side_effect = socket.timeout("timeout")
        with self.assertRaises(api.ApiError):
            api.lookup_ip("")

    def test_bulk_partial_success_and_post_body(self):
        ips = ["203.0.113.15", "2001:db8::15"]
        self.respond(fixture("bulk"))
        results = api.lookup_bulk(ips, "fake-key")
        self.assertEqual(results[0][1]["ip"], ips[0])
        self.assertEqual(results[1], (ips[1], None, "Example lookup failed"))
        request = self.urlopen.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.full_url, api.API + "/bulk")
        self.assertEqual(json.loads(request.data), {"ips": ips})

    def test_bulk_limit_prevents_request(self):
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_bulk(["192.0.2.%d" % n for n in range(1, 12)], "fake-key")
        self.assertEqual(raised.exception.code, "TOO_MANY")
        self.urlopen.assert_not_called()
