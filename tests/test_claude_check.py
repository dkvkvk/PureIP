"""Claude 专项检查。测试过程不访问外网、不读取本机网络配置。"""

import io
import json
import os
import socket
import ssl
import subprocess
import threading
import time
import unittest
import urllib.request
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from dkly_ip import claude_check as cc, env_check
from dkly_ip.status import STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN


API = env_check.CLAUDE_MESSAGES_URL
AUTH = b'{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}'
PAGE = b"<html><title>Sign in | Claude</title></html>"
COMPONENTS = ("claude.ai", "Claude API (api.anthropic.com)", "Claude Code",
              "Claude Console (platform.claude.com)")


class Response(io.BytesIO):
    def __init__(self, url, code=200, body=PAGE, headers=None):
        super().__init__(body)
        self.url, self.status, self.headers = url, code, headers or {}
        self.sizes = []

    def geturl(self):
        return self.url

    def getcode(self):
        return self.status

    def read(self, size=-1):
        self.sizes.append(size)
        return super().read(size)


class ClaudeCheckTests(unittest.TestCase):
    def setUp(self):
        for target in ("urllib.request.urlopen", "socket.getaddrinfo", "socket.socket",
                       "socket.create_connection", "subprocess.run"):
            self.mock(target, side_effect=AssertionError("unexpected call " + target))
        self.mock("dkly_ip.claude_check.get_ssl_context")
        self.fetch = self.mock("urllib.request.build_opener").return_value.open
        self.fetch.side_effect = self.respond
        self.dns = self.mock("dkly_ip.env_check._configured_dns_servers", return_value=["127.0.0.1"])
        self.mock("dkly_ip.env_check.local_tz_offset_seconds", return_value=28800)
        env = patch.dict(os.environ, {"ANTHROPIC_BASE_URL": "", "NODE_TLS_REJECT_UNAUTHORIZED": "",
                                      "ANTHROPIC_API_KEY": "secret-not-for-probes"})
        env.start()
        self.addCleanup(env.stop)
        self.components = [{"name": name, "status": "operational"} for name in COMPONENTS]
        self.exit = {"ip": "8.8.8.8", "country_code": "us", "success": True,
                     "timezone": {"offset": -18000}}
        self.overrides = {}

    def mock(self, target, **kwargs):
        item = patch(target, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def respond(self, req, timeout):
        url = req.full_url
        if url in self.overrides:
            response = self.overrides[url]
            if isinstance(response, Exception):
                raise response
            return response
        if url == cc.EGRESS_URL:
            return Response(url, body=json.dumps(self.exit).encode())
        if url == cc.STATUS_URL:
            return Response(url, body=json.dumps({"components": self.components}).encode())
        if url == API:
            raise HTTPError(url, 401, "unauthorized", {}, io.BytesIO(AUTH))
        if url in (cc.WEB_URL, cc.CONSOLE_URL):
            return Response(url)
        self.fail("unexpected destination: " + url)

    def probe(self, url, response):
        self.overrides[url] = response
        return cc._endpoint(url, time.monotonic() + 5)

    def test_public_endpoints_only_no_keys_and_sanitized_report(self):
        result = cc.run_claude_check(timeout=15)
        self.assertEqual(result.status, STATUS_CLEAN)
        self.assertTrue(result.can_open_web())
        self.assertEqual(list(result.checks), list(cc.LABELS))
        self.assertEqual(result.checks["official"].status, STATUS_CLEAN)
        self.assertIn("401", result.checks["api"].detail)
        self.assertEqual(result.checks["timezone"].status, STATUS_IDLE)
        self.assertIn("UTC-05:00", result.checks["timezone"].detail)
        self.assertIn("首次", result.checks["exit"].detail)
        self.assertIn("上游未知", result.checks["dns"].detail)
        self.assertIn("WebRTC", result.summary())
        self.assertIn("账号状态", result.summary())
        for private in ("8.8.8.8", "127.0.0.1", "secret-not-for-probes"):
            self.assertNotIn(private, result.summary() + repr(result))
        seen = []
        for args, kwargs in self.fetch.call_args_list:
            req = args[0]
            seen.append(req.full_url)
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(set(dict(req.header_items())), {"User-agent", "Accept"})
            self.assertIsNone(req.data)
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLessEqual(kwargs["timeout"], 5)
        self.assertCountEqual(seen, [cc.WEB_URL, API, cc.CONSOLE_URL, cc.STATUS_URL, cc.EGRESS_URL])
        self.dns.assert_called_once_with(5)

    def test_expected_405_and_auth_challenge_only(self):
        for code, body in ((401, AUTH), (405, b'{"detail":"Method Not Allowed"}'),
                           (405, b'{"error":{"type":"invalid_request_error"}}'),
                           (405, b'Method Not Allowed')):
            with self.subTest(code=code, body=body):
                response = HTTPError(API, code, "error", {}, io.BytesIO(body))
                self.assertEqual(self.probe(API, response).status, STATUS_CLEAN)
                self.assertTrue(response.closed)
        for code, body in ((401, b""), (405, b"<html>Method Not Allowed</html>"),
                           (200, b"{}"), (200, b""), (200, PAGE), (401, b'{"error":"portal"}')):
            with self.subTest(code=code, body=body):
                self.assertNotEqual(self.probe(API, Response(API, code, body)).status, STATUS_CLEAN)

    def test_interstitials_and_redirected_portal_never_pass(self):
        for body in (b"", b"<html>Sign into Wi-Fi</html>", b'{"service":"Claude"}',
                     b'<html><title>Internet portal</title>Blocked site: https://claude.ai/</html>'):
            with self.subTest(body=body):
                response = Response(cc.WEB_URL, body=body)
                self.assertEqual(self.probe(cc.WEB_URL, response).reason, "unexpected")
                self.assertTrue(response.closed)
        spoofed = Response("https://portal.example/login", 451)
        self.assertEqual(self.probe(cc.WEB_URL, spoofed).reason, "redirect")
        self.assertEqual(spoofed.sizes, [])

    def test_console_title_after_preload_tags_is_found_with_a_bounded_read(self):
        head = b"<html><head>" + b'<link rel="preload" href="/main.js">' * 190
        self.assertGreater(len(head), 4096)
        page = head + b"<title>Sign in | Claude Platform</title>" + b" " * 20000
        response = Response(cc.CONSOLE_URL, body=page)
        self.assertEqual(self.probe(cc.CONSOLE_URL, response).status, STATUS_CLEAN)
        self.assertEqual(response.sizes, [16384])
        self.assertTrue(response.closed)
        gated = Response(cc.WEB_URL, 403, headers={"CF-Mitigated": "challenge"})
        self.assertEqual(self.probe(cc.WEB_URL, gated).reason, "challenge")
        self.assertEqual(gated.sizes, [])
        api = Response(API, 401, AUTH)
        self.assertEqual(self.probe(API, api).status, STATUS_CLEAN)
        self.assertEqual(api.sizes, [4096])

    def test_only_known_same_origin_redirects_are_contacted(self):
        for location in ("https://claude.ai.example/login", "https://claude.ai@evil.test/",
                         "http://claude.ai/login", "//portal.example", "https://claude.ai:444/",
                         "/sign-in", "/login?next=https://evil.test", "", r"/\evil.test"):
            self.fetch.reset_mock()
            with self.subTest(location=location):
                response = Response(cc.WEB_URL, 302, headers={"Location": location})
                self.assertEqual(self.probe(cc.WEB_URL, response).reason, "redirect")
                self.assertEqual(self.fetch.call_count, 1)
                self.assertTrue(response.closed)
        self.overrides["https://claude.ai/new"] = Response("https://claude.ai/new")
        self.assertEqual(self.probe(cc.WEB_URL, Response(cc.WEB_URL, 302,
                         headers={"Location": "/new"})).status, STATUS_CLEAN)
        self.assertEqual(self.probe(API, Response(API, 307, headers={"Location": "/"})).reason, "redirect")
        self.assertEqual(self.probe(cc.WEB_URL, Response(cc.WEB_URL, 302,
                         headers={"Location": "/unsupported-region"})).reason, "region")
        for origin, reason in (("https://www.anthropic.com", "region"), ("https://portal.test", "redirect")):
            self.fetch.reset_mock()
            location = origin + "/unsupported-country"
            self.assertEqual(self.probe(cc.WEB_URL, Response(cc.WEB_URL, 302,
                             headers={"Location": location})).reason, reason)
            self.assertEqual(self.fetch.call_count, 1)

    def test_redirect_handler_disables_default_urllib_following(self):
        handler = cc._NoRedirect()
        for code in (301, 302, 303, 307, 308):
            response = Response(cc.WEB_URL, code, headers={"Location": "https://another.example"})
            request = urllib.request.Request(cc.WEB_URL)
            method = getattr(handler, "http_error_%d" % code)
            self.assertIs(method(request, response, code, "", response.headers), response)
            self.assertEqual(response.sizes, [])

    def test_same_page_redirect_loop_stops_at_three_gets(self):
        self.fetch.side_effect = lambda request, **kwargs: Response(
            request.full_url, 302, headers={"Location": "/login"})
        item = cc._endpoint(cc.WEB_URL, time.monotonic() + 1)
        self.assertEqual((item.reason, self.fetch.call_count), ("unexpected", 3))

    def test_region_has_priority_over_auth_or_verification(self):
        for code in (401, 403, 405, 451):
            with self.subTest(code=code):
                self.overrides[API] = HTTPError(API, code, "", {"CF-Mitigated": "challenge"},
                                                io.BytesIO(b'{"error":{"type":"unsupported_country"}}'))
                result = cc.run_claude_check()
                self.assertEqual(result.status, STATUS_RISK)
                self.assertEqual(result.checks["api"].reason, "region")
                self.assertFalse(result.can_open_web())

    def test_challenge_is_not_an_account_verdict_and_never_retried(self):
        self.overrides[cc.WEB_URL] = Response(cc.WEB_URL, 403, headers={"CF-Mitigated": "challenge"})
        result = cc.run_claude_check()
        self.assertEqual(result.status, STATUS_WARN)
        self.assertIn("验证", result.checks["web"].detail)
        self.assertIn("验证", result.advice)
        self.assertIn("无法判断账号状态", result.summary())
        self.assertTrue(result.can_open_web())
        self.assertEqual(sum(args[0].full_url == cc.WEB_URL for args, _ in self.fetch.call_args_list), 1)

    def test_generic_forbidden_is_not_assumed_to_be_browser_verification(self):
        self.overrides[cc.WEB_URL] = HTTPError(cc.WEB_URL, 403, "", {}, io.BytesIO(b"Forbidden"))
        report = cc.run_claude_check()
        self.assertEqual(report.checks["web"].reason, "denied")
        self.assertNotIn("需浏览器验证", report.summary())
        self.assertFalse(report.can_open_web())

    def test_cannot_open_on_tls_errors_dead_network_or_unknown_web(self):
        for fault, reason in ((ssl.SSLCertVerificationError("not trusted"), "certificate"),
                              (ssl.SSLError("bad handshake"), "tls"), (socket.gaierror(), "network"),
                              (socket.timeout(), "network"), (ConnectionResetError(), "network")):
            with self.subTest(reason=reason):
                self.overrides[cc.WEB_URL] = URLError(fault)
                result = cc.run_claude_check()
                self.assertEqual(result.checks["web"].reason, reason)
                self.assertEqual(result.checks["api"].status, STATUS_CLEAN)
                self.assertFalse(result.can_open_web())
                self.assertEqual(result.status, STATUS_WARN if reason == "network" else STATUS_RISK)
        for code, reason in ((429, "rate"), (500, "server"), (503, "server")):
            with self.subTest(code=code):
                self.overrides[cc.WEB_URL] = Response(cc.WEB_URL, code, b"")
                result = cc.run_claude_check()
                self.assertEqual(result.checks["web"].reason, reason)
                self.assertFalse(result.can_open_web())

    def test_only_relevant_outages_are_reported_and_do_not_override_certificate_error(self):
        self.components.append({"name": "Unrelated", "status": "major_outage"})
        self.assertEqual(cc.run_claude_check().status, STATUS_CLEAN)
        for state in ("degraded_performance", "partial_outage", "major_outage", "under_maintenance"):
            with self.subTest(state=state):
                self.components[2]["status"] = state
                result = cc.run_claude_check()
                self.assertEqual(result.status, STATUS_WARN)
                self.assertIn("官方", result.headline)
                self.assertIn("Code", result.checks["official"].detail)
                self.assertTrue(result.can_open_web())
        self.overrides[cc.CONSOLE_URL] = ssl.SSLCertVerificationError()
        self.assertEqual(cc.run_claude_check().status, STATUS_RISK)

    def test_malformed_missing_or_oversize_status_never_shows_all_normal(self):
        self.components.pop()
        self.assertEqual(cc.run_claude_check().checks["official"].reason, "unknown")
        for body in (b"[]", b"{", b'{"components":[null, {"name":"claude.ai","status":"other"}]}',
                     b" " * 65537, b'{"components": null}'):
            with self.subTest(size=len(body)):
                response = Response(cc.STATUS_URL, body=body)
                self.overrides[cc.STATUS_URL] = response
                result = cc.run_claude_check()
                self.assertEqual(response.sizes, [65537])
                self.assertEqual(result.status, STATUS_WARN)
                self.assertEqual(result.checks["official"].reason, "unknown")
                self.assertTrue(response.closed)
        self.overrides[cc.STATUS_URL] = Response("https://other.example")
        self.assertEqual(cc.run_claude_check().checks["official"].reason, "unknown")

    def test_expiry_at_exact_deadline_for_fractional_clock_origins(self):
        report = cc.run_claude_check()
        for start in (5.1, 65535.2345):
            report.finished = start
            deadline = start + cc.VALID_SECONDS
            for now, fresh in ((start - 1, False), (start, True), (deadline - 0.001, True),
                               (deadline, False), (deadline + 0.001, False)):
                with self.subTest(start=start, now=now), \
                        patch("dkly_ip.claude_check.time.monotonic", return_value=now):
                    self.assertEqual(report.fresh(), fresh)
                    self.assertEqual(report.can_open_web(), fresh)
                    self.assertEqual("过期" in report.summary(), not fresh)
                    if not fresh:
                        self.assertEqual(report.remaining(), 0)

    def test_egress_change_policy_and_stale_report(self):
        result = cc.run_claude_check("8.8.8.8")
        self.assertIn("相同", result.checks["exit"].detail)
        with patch("dkly_ip.claude_check.time.monotonic", return_value=result.finished + 60):
            self.assertFalse(result.can_open_web())
            self.assertIn("过期", result.summary())
        self.exit.update(ip="2606:4700:4700::1111", country_code="JP")
        changed = cc.run_claude_check(result.address)
        self.assertIn("变化", changed.headline)
        self.assertNotIn("2606", changed.summary())
        self.assertFalse(changed.can_open_web())
        self.exit.update(country_code="CN")
        restricted = cc.run_claude_check(result.address)
        self.assertEqual(restricted.checks["exit"].reason, "policy")
        self.assertIn("出口已变化", restricted.checks["exit"].detail)
        self.assertFalse(restricted.can_open_web())
        self.assertEqual(restricted.status, STATUS_WARN)

    def test_bad_egress_never_becomes_a_successful_check(self):
        for address in ("198.18.0.1", "127.0.0.1", "::1", "::ffff:10.0.0.1", "bad", [], "ff00::1"):
            with self.subTest(address=address):
                self.exit.update(ip=address)
                result = cc.run_claude_check()
                self.assertEqual(result.address, "")
                self.assertFalse(result.can_open_web())
                self.assertEqual(result.checks["exit"].reason, "unknown")
        self.exit.update(ip="1.1.1.1", country_code="ZZ", timezone={"offset": 72000000})
        result = cc.run_claude_check()
        self.assertEqual(result.checks["exit"].reason, "unknown")
        self.assertIn("未知", result.checks["timezone"].detail)

    def test_dns_configuration_is_only_a_hint_and_not_in_report(self):
        self.exit.update(timezone={"offset": 28800})
        self.dns.return_value = ["::ffff:223.5.5.5", "192.168.1.1"]
        result = cc.run_claude_check()
        self.assertEqual(result.checks["timezone"].status, STATUS_CLEAN)
        self.assertEqual(result.checks["dns"].reason, "dns")
        self.assertFalse(result.can_open_web())
        self.assertNotIn("223.5.5.5", result.summary())
        self.assertNotIn("192.168", result.summary())
        self.dns.return_value = ["1.1.1.1"]
        self.assertIn("未知", cc.run_claude_check().checks["dns"].detail)
        self.dns.side_effect = subprocess.TimeoutExpired("test", 1)
        self.assertEqual(cc.run_claude_check().checks["dns"].status, STATUS_IDLE)

    def test_custom_gateway_never_contacted_or_printed_and_unsafe_node_flag_takes_priority(self):
        with patch.dict(os.environ, {"ANTHROPIC_BASE_URL": "https://user:secret@private.example/v1"}):
            result = cc.run_claude_check()
            self.assertEqual(result.checks["code"].reason, "gateway")
            self.assertEqual(result.status, STATUS_WARN)
            self.assertNotIn("private.example", result.summary())
            self.assertNotIn("secret", repr(result))
            with patch.dict(os.environ, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}):
                unsafe = cc.run_claude_check()
                self.assertEqual(unsafe.status, STATUS_RISK)
                self.assertFalse(unsafe.can_open_web())

    def test_concurrent_jobs_share_a_deadline_with_partial_results(self):
        gate = threading.Barrier(6, timeout=2)
        release = threading.Event()

        def fetch(req, timeout):
            gate.wait()
            if req.full_url == cc.WEB_URL:
                release.wait(3)
            return self.respond(req, timeout)

        self.fetch.side_effect = fetch
        self.dns.side_effect = lambda timeout: (gate.wait(), ["1.1.1.1"])[1]
        start = time.monotonic()
        try:
            report = cc.run_claude_check(timeout=0.4)
            self.assertLess(time.monotonic() - start, 1.8)
            self.assertEqual(report.checks["web"].reason, "unknown")
            self.assertEqual(report.checks["api"].status, STATUS_CLEAN)
            self.assertFalse(report.can_open_web())
        finally:
            release.set()
