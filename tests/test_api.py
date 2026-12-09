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
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")
        self.urlopen.side_effect = HTTPError(api.HOST, code, "example", None,
                                             io.BytesIO(body))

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
        for error in (socket.timeout("timeout"), URLError(socket.timeout("timeout"))):
            with self.subTest(error=error):
                self.urlopen.side_effect = error
                with self.assertRaises(api.ApiError) as raised:
                    api.lookup_bulk(["203.0.113.15"], "fake-key")
                self.assertEqual(raised.exception.code, "TIMEOUT")

    def test_http_error_accepts_lists_and_plain_text(self):
        for body, expected in (
            ([{"message": "Service unavailable"}], "Service unavailable"),
            (b"Try again later", "Try again later"),
            ([], "HTTP 503"),
        ):
            with self.subTest(body=body):
                self.http_error(503, body)
                with self.assertRaises(api.ApiError) as raised:
                    api.lookup_ip("")
                self.assertEqual(raised.exception.code, "HTTP_503")
                self.assertEqual(str(raised.exception), expected)

    def test_transport_disconnect_and_non_dict_bulk(self):
        self.urlopen.side_effect = ConnectionResetError("disconnect")
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_bulk(["203.0.113.15"], "fake-key")
        self.assertEqual(raised.exception.code, "NETWORK")
        self.urlopen.side_effect = None
        for body in ([], {"results": []}):
            with self.subTest(body=body):
                self.respond(body)
                with self.assertRaises(api.ApiError) as raised:
                    api.lookup_bulk(["203.0.113.15"], "fake-key")
                self.assertEqual(raised.exception.code, "BAD_RESPONSE")

    def test_success_status_with_error_body(self):
        self.respond(fixture("error"))
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_ip("", "fake-key")
        self.assertEqual(raised.exception.code, "INVALID_KEY")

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

    def test_bulk_does_not_send_invalid_values_or_duplicates(self):
        self.respond(fixture("bulk"))
        rows = api.lookup_bulk(["bad", "203.0.113.15", "203.0.113.15", "203.0.113.16"],
                               "fake-key")
        self.assertEqual(rows[0], ("bad", None, "不是合法 IP"))
        self.assertEqual(rows[1][1]["ip"], "203.0.113.15")
        self.assertIsNone(rows[2][1])
        self.assertIsNotNone(rows[2][2])
        request = self.urlopen.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"ips": ["203.0.113.15", "203.0.113.16"]})

    def test_keyless_bulk_stops_after_transport_failure(self):
        self.urlopen.side_effect = [io.BytesIO(b'{"ip": "203.0.113.15"}'), URLError("offline"), URLError("offline")]
        result = api.lookup_bulk(["203.0.113.15", "203.0.113.16", "203.0.113.17"])
        self.assertEqual(result[0][1]["ip"], "203.0.113.15")
        self.assertTrue(all(error and "网络不通" in error for _, _, error in result[1:]))
        self.assertEqual(self.urlopen.call_count, 3)

    def test_keyless_falls_back_on_transient_and_http_5xx(self):
        for error in (URLError(ConnectionResetError("reset")),
                      HTTPError(api.HOST, 502, "bad gateway", None, io.BytesIO(b'{"error":{"code":"UPSTREAM"}}'))):
            with self.subTest(error=error):
                self.urlopen.reset_mock()
                body = {"success": True, "ip": "1.1.1.1", "country_code": "AU",
                        "connection": {"asn": 13335, "org": "Cloudflare"},
                        "timezone": {"id": "Australia/Sydney", "abbr": "AEST", "offset": 36000}}
                self.urlopen.side_effect = [error, io.BytesIO(json.dumps(body).encode())]
                info = api.lookup_ip("1.1.1.1", timeout=3)
                self.assertEqual((info["source"], info["cc"], info["asn"], info["tz_offset"]),
                                 ("ipwho.is", "AU", 13335, 36000))
                request = self.urlopen.call_args.args[0]
                self.assertEqual(request.full_url, "https://ipwho.is/1.1.1.1")
                self.assertIsNone(request.get_header("X-api-key"))
                self.assertEqual(self.urlopen.call_args.kwargs["timeout"], 3)

    def test_keyless_never_uses_unmatched_backup_response(self):
        self.urlopen.side_effect = [URLError("offline"), io.BytesIO(b'{"success":true,"ip":"8.8.8.8"}')]
        with self.assertRaises(api.ApiError) as raised:
            api.lookup_ip("1.1.1.1")
        self.assertEqual(raised.exception.code, "NETWORK")

    def test_batch_http_429_skips_network_until_retry(self):
        with patch.object(api, "_batch_retry_at", 0.0):
            self.urlopen.side_effect = HTTPError(api.KEYLESS_BATCH_URL, 429, "rate limit",
                                                 {"X-Ttl": "15"}, io.BytesIO(b"{}"))
            self.assertEqual(api.lookup_keyless_batch(["1.1.1.1"]), {})
            self.assertEqual(api.lookup_keyless_batch(["8.8.8.8"]), {})
            self.urlopen.assert_called_once()

    def test_retries_on_transient_ssl_eof(self):
        import ssl

        eof1 = URLError(ssl.SSLEOFError("EOF occurred in violation of protocol"))
        eof2 = URLError("TLS/SSL connection has been closed (EOF) (_ssl.c:1010)")
        payload = json.dumps(fixture("keyless")).encode("utf-8")
        self.urlopen.side_effect = [eof1, eof2, io.BytesIO(payload)]
        with patch("dkly_ip.api.time.sleep"):
            info = api.lookup_ip("203.0.113.15")
        self.assertEqual(info["org"], "Example Network")
        self.assertEqual(self.urlopen.call_count, 3)

    def test_lookup_cache_hits_for_explicit_query_and_skips_self_check(self):
        api.clear_cache()
        self.respond(fixture("keyless"))
        first = api.lookup_ip("203.0.113.15", use_cache=True)
        second = api.lookup_ip("203.0.113.15", use_cache=True)
        self.assertEqual(first["org"], second["org"])
        self.assertEqual(self.urlopen.call_count, 1)

        # 本机出口检测（query=""）不走缓存
        self.respond(fixture("keyless"))
        api.lookup_ip("", use_cache=True)
        self.respond(fixture("keyless"))
        api.lookup_ip("", use_cache=True)
        self.assertEqual(self.urlopen.call_count, 3)
        api.clear_cache()
