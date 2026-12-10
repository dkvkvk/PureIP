import errno
import io
import json
import socket
import subprocess
import time
import unittest
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import MagicMock, mock_open, patch
from urllib.error import HTTPError, URLError

from dkly_ip import api, env_check, reputation
from dkly_ip.status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from dkly_ip.ui import dialogs


EXPECTED_PROBES = (
    ("Claude", "https://api.anthropic.com/v1/messages"),
    ("ChatGPT", "https://ios.chat.openai.com/public-api/mobile/server_status/v1"),
    ("Gemini", "https://gemini.google.com"),
    ("Google", "https://www.google.com/generate_204"),
    ("GitHub", "https://github.com"),
)
CHATGPT_NORMAL = b'{"status":"normal","message":null}'
CLAUDE_NO_AUTH = b'{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}'
CLAUDE_METHOD_ERROR = b'{"type":"error","error":{"type":"invalid_request_error","message":"Method Not Allowed"}}'


class FakeResponse(io.BytesIO):
    def __init__(self, data=b"", *, status=200, url=None, headers=None):
        super().__init__(data)
        self.status = status
        self.url = url
        self.headers = headers or {}
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)

    def geturl(self):
        return self.url


class EnvCheckTests(unittest.TestCase):
    def setUp(self):
        env_check._rdap_network.cache_clear()
        self.addCleanup(env_check._rdap_network.cache_clear)
        for target in ("urllib.request.urlopen", "socket.getaddrinfo", "socket.gethostbyaddr", "socket.socket"):
            guard = patch(target, side_effect=AssertionError("Unexpected live network call: " + target))
            guard.start()
            self.addCleanup(guard.stop)

    def probe_endpoint(self, name, code, body=b"", *, url=None, headers=None):
        target = dict(env_check.PROBE_SERVICES)[name]
        if code >= 400:
            error = HTTPError(url or target, code, "fixture", headers, io.BytesIO(body))
            response = {"side_effect": error}
        else:
            response = {"return_value": FakeResponse(body, status=code, url=url, headers=headers)}
        with patch("urllib.request.urlopen", **response):
            return env_check.probe_service(name, target)

    def assert_ai_score(self, probes, points):
        ip = {"ip": "8.8.8.8", "conn_type": "isp"}
        result = env_check.compute_risk_score(ip, probes=probes)
        dim = result["dimensions"]["ai"]
        self.assertEqual((dim["score"], dim["cap"]), (points, 20))
        self.assertEqual(result["score"], points)

    def test_default_probe_targets(self):
        self.assertEqual(env_check.PROBE_SERVICES, EXPECTED_PROBES)

    def test_claude_official_endpoint_401_and_405_are_reachable_and_unpenalized(self):
        for code, body in ((401, CLAUDE_NO_AUTH), (405, CLAUDE_METHOD_ERROR)):
            with self.subTest(code=code):
                result = self.probe_endpoint("Claude", code, body)
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_CLEAN, code, None))
                self.assertRegex(result["summary"], r"^可用 · \d+ms$")
                self.assert_ai_score([result], 0)

    def test_claude_region_evidence_takes_precedence_over_401_403_and_405(self):
        cases = (
            (451, b"", {"CF-Mitigated": "challenge"}),
            (403, b'{"error":{"type":"unsupported_country"}}', None),
            (403, b'{"error":{"code":"unsupported_country"}}', {"CF-Mitigated": "challenge"}),
            (405, b"Anthropic API is not available in your country.", None),
            (405, b"unsupported_country", None),
            (405, b'{"detail":"Anthropic API is not available in your country."}', None),
            (401, b'{"error":{"type":"unsupported_country"}}', None),
        )
        for code, body, headers in cases:
            with self.subTest(code=code, body=body):
                result = self.probe_endpoint("Claude", code, body, headers=headers)
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_RISK, code, "region"))
                self.assertTrue(result["summary"].startswith("地区不支持"))
                self.assert_ai_score([result], 15)

    def test_claude_and_chatgpt_real_403_challenges_are_warn_and_add_five_points(self):
        cases = (("Claude", None), ("Claude", {"CF-Mitigated": "challenge"}),
                 ("ChatGPT", {"CF-Mitigated": "challenge"}))
        for name, headers in cases:
            with self.subTest(name=name, headers=headers):
                result = self.probe_endpoint(name, 403, b"<html>Access denied</html>", headers=headers)
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_WARN, 403, "challenge"))
                self.assertRegex(result["summary"], r"^人机盾/风控 \(403\) · \d+ms$")
                self.assert_ai_score([result], 5)

    def test_foreign_portal_does_not_mark_api_available_or_incur_region_points(self):
        for name in ("Claude", "ChatGPT"):
            for code in (200, 401, 403, 405, 451):
                with self.subTest(name=name, code=code):
                    result = self.probe_endpoint(name, code, CHATGPT_NORMAL, url="https://portal.example/login")
                    self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_WARN, code, None))
                    self.assertIn("跳转至其他站点", result["summary"])
                    self.assert_ai_score([result], 0)

    def test_same_host_api_login_and_different_port_do_not_borrow_positive_health_checks(self):
        cases = (
            ("Claude", 401, CLAUDE_NO_AUTH, "https://api.anthropic.com/login"),
            ("Claude", 405, CLAUDE_METHOD_ERROR, "https://api.anthropic.com:8443/v1/messages"),
            ("ChatGPT", 200, CHATGPT_NORMAL, "https://ios.chat.openai.com/login"),
            ("ChatGPT", 200, CHATGPT_NORMAL, "http://ios.chat.openai.com/public-api/mobile/server_status/v1"),
        )
        for name, code, body, url in cases:
            with self.subTest(url=url):
                result = self.probe_endpoint(name, code, body, url=url)
                self.assertEqual((result["status"], result["finding"]), (STATUS_WARN, None))

    def test_claude_server_failures_and_timeout_are_not_ai_penalties(self):
        for code in (500, 502, 503):
            with self.subTest(code=code):
                result = self.probe_endpoint("Claude", code, b'{"error":{"message":"server unavailable"}}')
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_RISK, code, None))
                self.assert_ai_score([result], 0)
        with patch("urllib.request.urlopen", side_effect=URLError(socket.timeout())):
            result = env_check.probe_service(*env_check.PROBE_SERVICES[0])
        self.assertEqual((result["status"], result["summary"], result["finding"]), (STATUS_RISK, "连接超时", None))
        self.assert_ai_score([result], 0)
        class TimedOutBody(io.BytesIO):
            def read(self, _size=-1):
                raise socket.timeout()

        url = dict(EXPECTED_PROBES)["Claude"]
        error = HTTPError(url, 405, "Method Not Allowed", None, TimedOutBody())
        with patch("urllib.request.urlopen", side_effect=error):
            result = env_check.probe_service("Claude", url)
        self.assertEqual((result["status"], result["summary"], result["finding"]), (STATUS_RISK, "连接超时", None))

    def test_claude_endpoint_html_interstitial_is_not_available(self):
        for code in (200, 401, 405):
            with self.subTest(code=code):
                result = self.probe_endpoint("Claude", code, b"<html><title>Sign in</title></html>")
                self.assertEqual((result["status"], result["finding"]), (STATUS_WARN, None))

    def test_chatgpt_status_api_reads_normal_json_as_available(self):
        result = self.probe_endpoint("ChatGPT", 200, CHATGPT_NORMAL)
        self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_CLEAN, 200, None))
        self.assertRegex(result["summary"], r"^可用 · \d+ms$")
        self.assert_ai_score([result], 0)

    def test_chatgpt_403_country_code_is_region_even_if_another_error_field_is_present(self):
        for body in (
            b'{"error":{"code":"unsupported_country_region_territory","type":"request_forbidden"}}',
            b'{"error":{"error_type":"unsupported_country"}}',
        ):
            with self.subTest(body=body):
                result = self.probe_endpoint("ChatGPT", 403, body)
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_RISK, 403, "region"))
                self.assertTrue(result["summary"].startswith("地区不支持"))
                self.assert_ai_score([result], 15)

    def test_chatgpt_200_login_page_and_non_normal_status_are_not_available(self):
        for body in (b"<html><title>Sign in</title></html>", b'{"status":"maintenance"}',
                     b'{"status":"normal","error":{"message":"backend failure"}}',
                     b'{"status":"normal"', b'["normal"]', b""):
            with self.subTest(body=body):
                result = self.probe_endpoint("ChatGPT", 200, body)
                self.assertEqual((result["status"], result["code"], result["finding"]), (STATUS_WARN, 200, None))
                self.assertIn("连通性响应异常", result["summary"])
                self.assert_ai_score([result], 0)

    def test_chatgpt_timeout_or_portal_leaves_the_other_four_probes_available(self):
        def fetch(request, **_kwargs):
            if request.full_url == EXPECTED_PROBES[1][1]:
                if chatgpt_status == STATUS_RISK:
                    raise URLError(socket.timeout())
                return FakeResponse(CHATGPT_NORMAL, url="https://portal.example/login")
            if request.full_url == EXPECTED_PROBES[0][1]:
                raise HTTPError(request.full_url, 405, "Method Not Allowed", None, io.BytesIO(CLAUDE_METHOD_ERROR))
            return FakeResponse(status=204 if request.full_url == EXPECTED_PROBES[3][1] else 200)

        for chatgpt_status, summary in ((STATUS_RISK, "连接超时"), (STATUS_WARN, "跳转至其他站点")):
            with self.subTest(chatgpt_status=chatgpt_status), patch("urllib.request.urlopen", side_effect=fetch):
                results = env_check.probe_all_services()
                self.assertEqual([item["name"] for item in results], [name for name, _ in EXPECTED_PROBES])
                self.assertEqual([item["status"] for item in results],
                                 [STATUS_CLEAN, chatgpt_status, STATUS_CLEAN, STATUS_CLEAN, STATUS_CLEAN])
                self.assertTrue(results[1]["summary"].startswith(summary))
                self.assertIsNone(results[1]["finding"])
                self.assert_ai_score(results, 0)

    def test_environment_timezone_and_locale_checks(self):
        jp_info = {"ip": "203.0.113.10", "cc": "JP", "tz_offset": 9 * 3600}
        env_mismatch = env_check.check_environment(
            jp_info, local_offset=8 * 3600, sys_locale="zh-CN"
        )
        self.assertFalse(env_mismatch["tz_match"])
        self.assertTrue(env_mismatch["locale_warn"])
        self.assertIn("不一致", env_mismatch["tz_detail"])

        env_match = env_check.check_environment(
            jp_info, local_offset=9 * 3600, sys_locale="en-US"
        )
        self.assertTrue(env_match["tz_match"])
        self.assertFalse(env_match["locale_warn"])

        env_unknown = env_check.check_environment(
            {"ip": "203.0.113.10", "cc": "US"}, local_offset=8 * 3600, sys_locale="en-US"
        )
        self.assertIsNone(env_unknown["tz_match"])

    def test_compute_risk_score_levels(self):
        residential = {"ip": "203.0.113.1", "conn_type": "isp", "sec": {}}
        proof = reputation.build_reputation(residential, dnsbl=reputation._dnsbl_summary(5))
        clean = env_check.compute_risk_score(
            residential, {"tz_match": True, "locale_warn": False}, proof,
            [{"name": name, "status": STATUS_CLEAN} for name in ("Claude", "ChatGPT", "Gemini")],
        )
        self.assertEqual(clean["score"], 0)
        self.assertEqual(clean["level"], STATUS_CLEAN)
        self.assertEqual(clean["label"], "极度纯净")

        hosting = env_check.compute_risk_score(
            {"ip": "1.1.1.1", "conn_type": "hosting", "sec": {"hosting": True}},
            {"tz_match": False, "locale_warn": True},
        )
        self.assertEqual(hosting["score"], 45)
        self.assertEqual(hosting["level"], STATUS_WARN)

        risky = env_check.compute_risk_score(
            {"ip": "198.51.100.9", "sec": {"vpn": True, "proxy": True, "threat": True}},
        )
        self.assertEqual(risky["score"], 100)
        self.assertEqual(risky["level"], STATUS_RISK)

    def test_probe_service_handles_ok_403_451_and_timeout(self):
        class FakeResp(io.BytesIO):
            status = 204

        with patch("urllib.request.urlopen", return_value=FakeResp(b"")):
            ok = env_check.probe_service("Google", "https://example.test")
            self.assertEqual(ok["status"], STATUS_CLEAN)
            self.assertIn("可用", ok["summary"])

        with patch("urllib.request.urlopen",
                   side_effect=HTTPError("https://example.test", 403, "Forbidden", None, io.BytesIO(b""))):
            cf = env_check.probe_service("Claude", "https://example.test")
            self.assertEqual(cf["status"], STATUS_WARN)
            self.assertIn("403", cf["summary"])

        with patch("urllib.request.urlopen",
                   side_effect=HTTPError("https://example.test", 451, "Unavailable", None, io.BytesIO(b""))):
            blocked = env_check.probe_service("Claude", "https://example.test")
            self.assertEqual(blocked["status"], STATUS_RISK)
            self.assertIn("451", blocked["summary"])

        with patch("urllib.request.urlopen", side_effect=URLError(socket.timeout("timeout"))):
            timed_out = env_check.probe_service("GitHub", "https://example.test")
            self.assertEqual(timed_out["status"], STATUS_RISK)
            self.assertEqual(timed_out["summary"], "连接超时")

    def test_native_rdap_matches_and_caches_canonical_address(self):
        ip = {"ip": "2606:4700:0::1111", "cc": "us"}
        response = FakeResponse(b'{"country":"US","name":"CLOUDFLARENET"}',
                                url="https://rdap.arin.net/registry/ip/2606:4700::1111")
        with patch("urllib.request.urlopen", return_value=response) as fetch:
            status, detail = env_check.check_native_ip(ip)
            self.assertEqual(status, STATUS_CLEAN)
            self.assertIn("原生 IP（注册地 US 与归属地一致）", detail)
            self.assertIn("CLOUDFLARENET", detail)
            status, detail = env_check.check_native_ip({"ip": "2606:4700::1111", "cc": "jp"})
            self.assertEqual(status, STATUS_WARN)
            self.assertIn("疑似广播 IP（注册地 US ≠ 归属地 JP）", detail)
            self.assertIn("出口归属地未知", env_check.check_native_ip({"ip": ip["ip"]})[1])
        fetch.assert_called_once()
        request = fetch.call_args.args[0]
        self.assertEqual(request.full_url, "https://rdap.org/ip/2606:4700::1111")
        self.assertEqual(request.get_header("Accept"), "application/rdap+json")
        self.assertEqual(fetch.call_args.kwargs["timeout"], 5)
        self.assertIsNotNone(fetch.call_args.kwargs["context"])

    def test_native_does_not_guess_from_rdap_entity_or_invalid_data(self):
        info = {"ip": "8.8.8.8", "cc": "US"}
        for body in (b'{"entities":[{"country":"US"}]}', b'{"country":"XX"}', b"[]", b"<html>"):
            with self.subTest(body=body):
                env_check._rdap_network.cache_clear()
                with patch("urllib.request.urlopen", return_value=FakeResponse(body)):
                    self.assertEqual(env_check.check_native_ip(info), env_check.NATIVE_UNKNOWN)
        for address in (None, "127.0.0.1", "224.0.0.1", "not-an-ip"):
            with self.subTest(address=address):
                self.assertEqual(env_check.check_native_ip({"ip": address, "cc": "US"}),
                                 env_check.NATIVE_UNKNOWN)

    def test_native_retries_on_next_run_after_transient_failure(self):
        info = {"ip": "8.8.8.8", "cc": "US"}
        with patch("urllib.request.urlopen", side_effect=[
            socket.timeout(), FakeResponse(b'{"country":"US"}')
        ]) as fetch:
            self.assertEqual(env_check.check_native_ip(info), env_check.NATIVE_UNKNOWN)
            self.assertEqual(env_check.check_native_ip(info)[0], STATUS_CLEAN)
            self.assertEqual(fetch.call_count, 2)

    def test_echo_uses_family_fixed_socket_and_verified_https(self):
        for family, host, address, public in (
            (socket.AF_INET, "api.ipify.org", ("1.1.1.1", 443), "8.8.8.8"),
            (socket.AF_INET6, "api6.ipify.org", ("2606:4700::1111", 443, 0, 0), "2001:4860::8888"),
        ):
            with self.subTest(family=family):
                raw, tls, context = MagicMock(), MagicMock(), MagicMock()
                raw.__enter__.return_value = raw
                context.wrap_socket.return_value = tls
                tls.__enter__.return_value = tls
                wire_response = "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(public), public)
                tls.makefile.return_value = io.BytesIO(wire_response.encode("ascii"))
                with patch("socket.getaddrinfo", return_value=[(family, socket.SOCK_STREAM, 6, "", address)]) as dns, \
                        patch("socket.socket", return_value=raw) as create, \
                        patch.object(env_check, "_ssl_context", return_value=context):
                    self.assertEqual(env_check._echo_ip(family, time.monotonic() + 5), public)
                dns.assert_called_once_with(host, 443, family, socket.SOCK_STREAM)
                create.assert_called_once_with(family, socket.SOCK_STREAM, 6)
                raw.connect.assert_called_once_with(address)
                context.wrap_socket.assert_called_once_with(raw, server_hostname=host)
                self.assertTrue(tls.sendall.call_args.args[0].startswith(b"GET / HTTP/1.1\r\n"))
                self.assertGreater(raw.settimeout.call_args.args[0], 0)
                self.assertLessEqual(raw.settimeout.call_args.args[0], 5)

    def test_dual_stack_keeps_dns_and_timeout_failures_unknown(self):
        for failure in (socket.timeout(), socket.gaierror(), ValueError("bad echo"),
                        OSError(errno.ECONNREFUSED, "refused")):
            def echo(family, _deadline):
                if family == socket.AF_INET6:
                    raise failure
                return "8.8.8.8"

            with self.subTest(failure=failure), patch.object(env_check, "_echo_ip", side_effect=echo):
                self.assertEqual(env_check.check_dual_stack(), env_check.DUAL_STACK_UNKNOWN)

    def test_dual_stack_recognizes_each_single_stack_only_with_no_route(self):
        for available, detail in (
            (socket.AF_INET, "仅 IPv4 出口（无 IPv6 泄漏风险）"),
            (socket.AF_INET6, "仅 IPv6 出口（未发现 IPv4 出口）"),
        ):
            def echo(family, _deadline):
                if family == available:
                    return "8.8.8.8" if family == socket.AF_INET else "2001:4860::8888"
                raise env_check._NoRoute()

            with self.subTest(available=available), patch.object(env_check, "_echo_ip", side_effect=echo):
                self.assertEqual(env_check.check_dual_stack(), (STATUS_CLEAN, detail))

        raw = MagicMock()
        raw.__enter__.return_value = raw
        raw.connect.side_effect = OSError(errno.ENETUNREACH, "unreachable")
        entry = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1111", 443, 0, 0))
        with patch("socket.getaddrinfo", return_value=[entry]), patch("socket.socket", return_value=raw):
            self.assertEqual(env_check._probe_egress(socket.AF_INET6, time.monotonic() + 5), (None, True))

    def test_dual_stack_compares_same_source_with_bounded_keyed_lookups(self):
        v4, v6 = "8.8.8.8", "2001:4860::8888"
        for geo6, status, detail in (
            ("JP", STATUS_CLEAN, "双栈一致（v4 JP / v6 JP）"),
            ("CN", STATUS_RISK, "检测到双栈分流泄漏（v4 JP ≠ v6 CN）"),
            ("", *env_check.DUAL_STACK_UNKNOWN),
        ):
            def lookup(request, *, timeout, context):
                self.assertTrue(0 < timeout <= 5)
                self.assertIsNotNone(context)
                self.assertEqual(request.get_header("X-api-key"), "test-key")
                self.assertTrue(request.full_url.startswith(api.API + "/?ip="))
                ip, code = (v4, "jp") if request.full_url.endswith(v4) else (v6, geo6)
                return FakeResponse(json.dumps({"ip": ip, "location": {"country": {"code": code}}}).encode())

            with self.subTest(geo6=geo6), patch("urllib.request.urlopen", side_effect=lookup) as fetch, \
                    patch.object(env_check, "_echo_ip", side_effect=lambda family, _: v4 if family == socket.AF_INET else v6):
                self.assertEqual(env_check.check_dual_stack("test-key"), (status, detail))
                self.assertEqual(fetch.call_count, 2)

    def test_diagnostics_lookup_uses_bounded_backup_without_retries(self):
        error = URLError(ConnectionResetError("reset"))
        with patch("urllib.request.urlopen", side_effect=error) as fetch, patch("time.sleep") as sleep:
            with self.assertRaises(api.ApiError):
                api.lookup_ip("8.8.8.8", timeout=2)
            self.assertEqual(fetch.call_count, 2)
            self.assertTrue(all(call.kwargs["timeout"] == 2 for call in fetch.call_args_list))
            self.assertEqual(fetch.call_args.args[0].full_url, "https://ipwho.is/8.8.8.8")
            sleep.assert_not_called()

    def test_dns_parses_resolv_conf_and_flags_configured_cross_region_resolver(self):
        config = "search example.test\n# nameserver 8.8.8.8\nnameserver 127.0.0.53\n  nameserver 223.5.5.5 # fallback\n"
        with patch.object(env_check.sys, "platform", "linux"), patch("builtins.open", mock_open(read_data=config)) as read:
            status, detail = env_check.check_dns_leak("jp")
            self.assertEqual(status, STATUS_RISK)
            self.assertIn("223.5.5.5", detail)
            self.assertIn("可能泄漏", detail)
            self.assertIsNone(env_check.check_dns_leak("CN")[0])
            self.assertEqual(env_check.check_dns_leak(None)[0], STATUS_WARN)
            self.assertEqual(read.call_args.args[0], "/etc/resolv.conf")
        with patch.object(env_check, "_configured_dns_servers", return_value=["::ffff:223.5.5.5"]):
            self.assertEqual(env_check.check_dns_leak("CN")[0], STATUS_CLEAN)

    def test_dns_reads_windows_connected_interface_settings_with_timeout(self):
        output = subprocess.CompletedProcess([], 0, "::\r\n::1\r\n198.18.0.1\r\nfe80::1%8\r\n", "")
        with patch.object(env_check.sys, "platform", "win32"), patch("subprocess.run", return_value=output) as run:
            status, detail = env_check.check_dns_leak("US")
            self.assertEqual(status, STATUS_WARN)
            self.assertIn("198.18.0.1", detail)
            self.assertIn("上游出口未知", detail)
        self.assertIn("-ConnectionState Connected", run.call_args.args[0][-1])
        self.assertEqual(run.call_args.kwargs["timeout"], 5)
        self.assertTrue(run.call_args.kwargs["check"])

    def test_dns_degrades_for_unidentified_invalid_and_unreadable_config(self):
        with patch.object(env_check, "_configured_dns_servers", return_value=["1.1.1.1"]):
            self.assertEqual(env_check.check_dns_leak("JP"),
                             (None, "系统配置 DNS 1.1.1.1，实际解析出口未知"))
        with patch.object(env_check, "_configured_dns_servers", return_value=["malformed", "0.0.0.0"]):
            self.assertEqual(env_check.check_dns_leak("JP")[0], None)
        for error in (OSError("not readable"), subprocess.TimeoutExpired("powershell.exe", 5)):
            with patch.object(env_check, "_configured_dns_servers", side_effect=error):
                self.assertEqual(env_check.check_dns_leak("JP"), env_check.DNS_UNKNOWN)

    def test_service_get_reads_at_most_4kb(self):
        response = FakeResponse(b"<title>Claude</title>" + b"a" * 8192)
        with patch("urllib.request.urlopen", return_value=response) as fetch:
            result = env_check.probe_service("Claude", "https://claude.ai")
        self.assertEqual(result["status"], STATUS_CLEAN)
        self.assertRegex(result["summary"], r"^可用 · \d+ms$")
        self.assertEqual(response.read_sizes, [4096])
        self.assertEqual(fetch.call_args.args[0].get_method(), "GET")
        self.assertEqual(fetch.call_args.kwargs["timeout"], 5)

    def test_service_distinguishes_region_redirect_error_and_challenge(self):
        target = "https://chatgpt.com"
        cases = (
            (FakeResponse(url=target + "/unsupported_country"), STATUS_RISK, "地区不支持"),
            (FakeResponse(b"<title>Not available in your region</title>"), STATUS_RISK, "地区不支持"),
            (FakeResponse(b'{"error":{"code":"unsupported_country_region_territory"}}', status=403),
             STATUS_RISK, "地区不支持"),
            (FakeResponse(b"Not available in your region", status=403, headers={"CF-Mitigated": "challenge"}),
             STATUS_WARN, "人机盾/风控 (403)"),
            (FakeResponse(b"<title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/a'>",
                          status=503), STATUS_WARN, "人机盾/风控 (503)"),
            (FakeResponse(b'<script>copy = "not available in your region";</script>Welcome to ChatGPT'),
             STATUS_CLEAN, "可用"),
            (FakeResponse(url="https://portal.test/unsupported-country"), STATUS_WARN, "跳转至其他站点"),
            (FakeResponse(status=405), STATUS_WARN, "HTTP 405"),
            (FakeResponse(url="https://auth.openai.com/login"), STATUS_CLEAN, "可用"),
        )
        for response, status, detail in cases:
            with self.subTest(detail=detail), patch("urllib.request.urlopen", return_value=response):
                result = env_check.probe_service("ChatGPT", target)
                self.assertEqual(result["status"], status)
                self.assertIn(detail, result["summary"])

    def test_service_handles_google_unexpected_response_and_connection_failure(self):
        with patch("urllib.request.urlopen", return_value=FakeResponse(b"<html>login</html>")):
            result = env_check.probe_service("Google", "https://www.google.com/generate_204")
            self.assertEqual(result["status"], STATUS_WARN)
            self.assertIn("连通性响应异常", result["summary"])
        with patch("urllib.request.urlopen", side_effect=URLError(ConnectionResetError("reset"))):
            result = env_check.probe_service("GitHub", "https://github.com")
            self.assertEqual(result["status"], STATUS_RISK)
            self.assertEqual(result["summary"], "无法连接")

    def test_probes_run_concurrently_and_keep_service_order(self):
        services = env_check.PROBE_SERVICES
        barrier = Barrier(len(services), timeout=3)

        def fetch(request, *, timeout, context):
            self.assertEqual(timeout, 5)
            self.assertIsNotNone(context)
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.get_header("Authorization"))
            self.assertIsNone(request.get_header("X-api-key"))
            barrier.wait()
            if request.full_url == EXPECTED_PROBES[0][1]:
                raise HTTPError(request.full_url, 401, "Unauthorized", None, io.BytesIO(CLAUDE_NO_AUTH))
            if request.full_url == EXPECTED_PROBES[1][1]:
                return FakeResponse(CHATGPT_NORMAL)
            return FakeResponse(status=204 if request.full_url == EXPECTED_PROBES[3][1] else 200)

        with patch("urllib.request.urlopen", side_effect=fetch) as request:
            results = env_check.probe_all_services(timeout=30)
        self.assertEqual(request.call_count, 5)
        self.assertEqual([result["name"] for result in results], [name for name, _ in services])
        self.assertTrue(all(result["status"] == STATUS_CLEAN for result in results))
        self.assertTrue(all(result["finding"] is None for result in results))
        self.assert_ai_score(results, 0)

    def test_probes_return_partial_results_at_deadline(self):
        release = Event()
        started = Event()
        finished = Event()
        chatgpt = EXPECTED_PROBES[1][1]

        def fetch(request, *, timeout, context):
            self.assertEqual(timeout, 0.3)
            if request.full_url == chatgpt:
                started.set()
                release.wait(3)
                finished.set()
                return FakeResponse(CHATGPT_NORMAL)
            if request.full_url == EXPECTED_PROBES[0][1]:
                raise HTTPError(request.full_url, 405, "Method Not Allowed", None, io.BytesIO(CLAUDE_METHOD_ERROR))
            return FakeResponse(status=204 if request.full_url == EXPECTED_PROBES[3][1] else 200)

        try:
            with patch("urllib.request.urlopen", side_effect=fetch), patch.object(env_check, "_ssl_context"):
                results = env_check.probe_all_services(timeout=0.3)
            self.assertTrue(started.is_set())
            self.assertFalse(finished.is_set(), "探针结果应在慢请求完成前返回")
            self.assertEqual([item["name"] for item in results], [name for name, _ in EXPECTED_PROBES])
            self.assertEqual([item["status"] for item in results], [STATUS_CLEAN, STATUS_RISK, *([STATUS_CLEAN] * 3)])
            self.assertEqual(results[1]["summary"], "连接超时")
            self.assertIsNone(results[1]["finding"])
        finally:
            release.set()
            if started.is_set():
                self.assertTrue(finished.wait(1))

    def test_full_diagnostics_aggregates_offline_signals_and_rescores(self):
        v4, v6 = "8.8.8.8", "2001:4860::8888"
        ip_info = {"ip": v4, "cc": "JP", "tz_offset": 9 * 3600, "sec": {"hosting": True},
                   "hostname": "example.test"}

        def fetch(request, **kwargs):
            self.assertTrue(0 < kwargs["timeout"] <= 5)
            url = request.full_url
            if url.startswith("https://rdap.org/"):
                return FakeResponse(b'{"country":"US"}')
            if url.startswith(api.HOST):
                ip, cc = (v4, "JP") if v4 in url else (v6, "CN")
                return FakeResponse(json.dumps({"ip": ip, "country_code": cc}).encode())
            if url.startswith("https://api.ipapi.is/"):
                return FakeResponse(b'{"ip":"8.8.8.8","is_vpn":true}')
            if url.startswith("http://ip-api.com/"):
                return FakeResponse(b'{"query":"8.8.8.8","status":"success","hosting":false}')
            if url == EXPECTED_PROBES[0][1]:
                raise HTTPError(url, 405, "Method Not Allowed", None, io.BytesIO(CLAUDE_METHOD_ERROR))
            if url == EXPECTED_PROBES[1][1]:
                return FakeResponse(CHATGPT_NORMAL)
            return FakeResponse(status=204)

        with patch("urllib.request.urlopen", side_effect=fetch) as requests, \
                patch.object(reputation, "get_tor_exits", return_value=frozenset()), \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary(3)), \
                patch.object(env_check, "_echo_ip", side_effect=lambda family, _: v4 if family == socket.AF_INET else v6), \
                patch.object(env_check, "_configured_dns_servers", return_value=["223.5.5.5"]), \
                patch.object(env_check, "local_tz_offset_seconds", return_value=8 * 3600), \
                patch.object(env_check, "local_locale_code", return_value="zh-CN"):
            result = env_check.run_full_diagnostics(ip_info, use_cache=False)
        self.assertEqual(requests.call_count, 10)
        self.assertEqual(result["env"]["native_status"], STATUS_WARN)
        self.assertEqual(result["env"]["dual_stack_status"], STATUS_RISK)
        self.assertEqual(result["env"]["dns_leak_status"], STATUS_RISK)
        self.assertFalse(result["env"]["tz_match"])
        self.assertTrue(result["env"]["locale_warn"])
        self.assertEqual(result["risk"]["score"], 80)
        self.assertEqual(result["risk"]["level"], STATUS_RISK)
        self.assertEqual(len(result["risk"]["reasons"]), 7)
        self.assertEqual(result["risk"]["dimensions"]["environment"]["score"], 25)
        self.assertEqual(result["reputation"]["sources_ok"], 3)
        self.assertEqual(len(result["probes"]), 5)

    def test_full_diagnostics_runs_categories_concurrently_and_keeps_unknowns(self):
        barrier = Barrier(5, timeout=3)

        def complete(value):
            def worker(*_args, **_kwargs):
                barrier.wait()
                return value
            return worker

        service = {"name": "Claude", "status": STATUS_WARN}
        with patch.object(env_check, "check_native_ip", side_effect=complete(env_check.NATIVE_UNKNOWN)), \
                patch.object(env_check, "check_dual_stack", side_effect=complete(env_check.DUAL_STACK_UNKNOWN)), \
                patch.object(env_check, "check_dns_leak", side_effect=complete(env_check.DNS_UNKNOWN)), \
                patch.object(env_check, "probe_all_services", side_effect=complete([service])), \
                patch.object(env_check, "lookup_reputation",
                             side_effect=complete(reputation.build_reputation({"ip": "8.8.8.8"}))):
            result = env_check.run_full_diagnostics({"ip": "8.8.8.8"}, api_key="test-key")
        self.assertEqual(result["risk"]["score"], 15)
        self.assertIsNone(result["env"]["native_status"])
        self.assertEqual(result["env"]["dual_stack_detail"], env_check.DUAL_STACK_UNKNOWN[1])
        self.assertEqual(result["env"]["dns_leak_detail"], env_check.DNS_UNKNOWN[1])
        self.assertEqual(result["probes"], [service])

    def test_low_score_with_leak_is_not_marked_clean(self):
        for field, score in (("dual_stack_status", 20), ("dns_leak_status", 15)):
            result = env_check.compute_risk_score({"ip": "8.8.8.8", "conn_type": "isp"}, {field: STATUS_RISK})
            self.assertEqual((result["score"], result["level"]), (score, STATUS_WARN))

    def test_score_counts_only_ai_region_and_403_findings(self):
        probes = [
            {"name": "Claude", "finding": "challenge", "code": 403},
            {"name": "ChatGPT", "finding": "region", "code": 451},
            {"name": "Gemini", "finding": "challenge", "code": 403},
            {"name": "Google", "finding": "region", "code": 451},
            {"name": "GitHub", "finding": "challenge", "code": 403},
        ]
        info = {"ip": "8.8.8.8", "conn_type": "isp"}
        result = env_check.compute_risk_score(info, probes=probes)
        ai = result["dimensions"]["ai"]
        self.assertEqual(result["score"], 20)
        self.assertEqual(ai["items"][1]["points"], 10)
        self.assertEqual(ai["items"][1]["applied"], 5)
        self.assertEqual(result["level"], STATUS_WARN)
        ignored = [
            {"name": "Claude", "status": STATUS_RISK, "code": None},
            {"name": "Gemini", "finding": "challenge", "code": 503},
        ]
        self.assertEqual(env_check.compute_risk_score(info, probes=ignored)["dimensions"]["ai"]["score"], 0)

    def test_dnsbl_and_very_high_abuse_score_use_reputation_cap(self):
        info = {"ip": "8.8.8.8", "conn_type": "isp"}
        external = {"ipapi.is": reputation._ipapi_source({
            "company": {"type": "isp", "abuser_score": "0.38 (Very High)"}})}
        listed = reputation._dnsbl_summary(5, ("Spamhaus", "SpamCop", "PSBL"))
        proof = reputation.build_reputation(info, external, dnsbl=listed)
        result = env_check.compute_risk_score(info, reputation=proof)
        dim = result["dimensions"]["reputation"]
        self.assertEqual(dim["score"], 45)
        self.assertEqual([item["points"] for item in dim["items"]], [40, 25])
        self.assertEqual([item["applied"] for item in dim["items"]], [40, 5])
        self.assertIn("DNSBL", result["risk_flags"])
        skipped = reputation._dnsbl_summary(skipped=["Spamhaus：127.255.255.254"])
        no_hit = reputation.build_reputation(info, dnsbl=skipped)
        self.assertEqual(env_check.compute_risk_score(info, reputation=no_hit)["score"], 0)

    def test_multiple_sources_increase_anonymity_weight_and_tor_caps_at_45(self):
        info = {"ip": "8.8.8.8", "conn_type": "isp", "sec": {"vpn": True, "proxy": True, "tor": True}}
        data = reputation._ipapi_source({"is_vpn": True, "is_proxy": True})
        proof = reputation.build_reputation(info, {"ipapi.is": data})
        dim = env_check.compute_risk_score(info, reputation=proof)["dimensions"]["anonymity"]
        self.assertEqual(dim["score"], 45)
        self.assertEqual([item["points"] for item in dim["items"]], [50, 35, 30])
        self.assertEqual([item["applied"] for item in dim["items"]], [45, 0, 0])

    def test_dialog_refreshes_and_copies_completed_diagnostics(self):
        info = {"ip": "8.8.8.8", "cc": "JP", "conn_type": "isp"}
        app = MagicMock()
        app.palette = {key: key for key in
                       ("bg", "accent", "dim", "card", "card2", "line", "green_fg",
                        "warn_fg", "red", "muted", "fg", "accent_fg")}
        app._egress = {"info": info}
        app.cfg = {"api_key": "test-key"}

        env = env_check.check_environment(info, local_offset=0, sys_locale="en-US")
        env.update(native_detail="注册地未知", dual_stack_status=STATUS_RISK,
                   dual_stack_detail="检测到分流", dns_leak_detail="上游出口未知")
        risk = env_check.compute_risk_score(info, env)
        proof = reputation.build_reputation(info, dnsbl=reputation._dnsbl_summary(3))
        result = {"env": env, "risk": risk, "reputation": proof, "probes": [
            {"name": "GitHub", "status": STATUS_CLEAN, "summary": "可用 · 10ms"}
        ]}
        widgets = []
        buttons = {}

        def widget(*_args, **_kwargs):
            item = MagicMock()
            widgets.append(item)
            return item

        def button(_parent, label, invoke, **_kwargs):
            buttons[label] = SimpleNamespace(invoke=invoke, widget=MagicMock())
            return buttons[label].widget

        with patch.object(dialogs.tk, "Frame", side_effect=widget), \
                patch.object(dialogs.tk, "Label", side_effect=widget), \
                patch.object(dialogs.tk, "Canvas", side_effect=widget), \
                patch.object(dialogs.tk, "Scrollbar", side_effect=widget), \
                patch.object(dialogs, "screen_bounds", return_value=(0, 0, 1280, 720)), \
                patch.object(dialogs, "button", side_effect=button), \
                patch.object(dialogs, "run_background") as background, \
                patch.object(dialogs, "run_full_diagnostics", return_value=result) as diagnostics:
            dialogs.Dialogs.open_diagnostics(app)
            diagnostics.assert_not_called()
            buttons["复制报告"].widget.configure.assert_called_with(state="disabled")
            root, window, work, done = background.call_args.args
            self.assertIs(root, app.root)
            self.assertIs(window, app._make_dialog.return_value)
            done(work(), None)
            diagnostics.assert_called_once_with(info, "test-key", use_cache=True)
            app._refresh_ip_assessment.assert_called_once_with(info, proof, result)
        buttons["复制报告"].widget.configure.assert_called_with(state="normal")
        buttons["复制报告"].invoke()
        report = app._clipboard.call_args.args[0]
        for text in ("综合风险分：20/100", "扣分项：IPv4/IPv6", "原生判定：注册地未知",
                     "双栈泄漏：检测到分流", "DNS 出口：上游出口未知", "GitHub：可用 · 10ms",
                     "多源验证：1/3 源", "DNSBL：0/3", "线路属性 0/35", "信誉与黑名单 0/45",
                     "匿名与代理 0/45", "原生与环境一致 20/25", "AI 平台实测风控 0/20"):
            self.assertIn(text, report)
        self.assertTrue(any(item.place.call_args and item.place.call_args.kwargs["relwidth"] == 0.2
                            for item in widgets))
        self.assertTrue(any(item.configure.call_args
                            and item.configure.call_args.kwargs.get("text") == "风险分 20/100 · 机房 / 注意"
                            for item in widgets))
