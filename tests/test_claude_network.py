"""Claude full checks use simulated DNS, HTTPS, route and browser observations."""

import socket
import subprocess
import threading
import time
import unittest
from unittest.mock import patch

from dkly_ip import claude_network as net
from dkly_ip.claude_browser import BrowserSample
from dkly_ip.claude_check import ALL_LABELS, LABELS, Check, ClaudeReport, explain_check
from dkly_ip.status import STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN


V4 = "8.8.8.8"
V6 = "2606:4700:4700::1111"
DNS = "9.9.9.9"
OTHER = "1.1.1.1"


def baseline():
    checks = {key: Check(STATUS_CLEAN, "正常") for key in LABELS}
    return ClaudeReport(checks, "基础检查", "建议", STATUS_CLEAN, "12:00:00", V4, country="US")


def sample(**changes):
    values = dict(ipv4=net.Route(V4, "US"), ipv6=net.Route(V6, "US"),
                  resolvers=(net.Route(DNS, "US"),),
                  profile={"ip": V4, "is_abuser": False, "is_datacenter": True},
                  tor=frozenset({OTHER}), browser=BrowserSample("complete", (V4, V6), (V4,), True))
    return net.NetworkSample(**dict(values, **changes))


class ClaudeNetworkTests(unittest.TestCase):
    def setUp(self):
        for target in ("urllib.request.urlopen", "urllib.request.build_opener", "socket.socket",
                       "socket.create_connection", "socket.getaddrinfo", "subprocess.run", "webbrowser.open"):
            self.mock(target, side_effect=AssertionError("unexpected operation: " + target))
        self.base = baseline()

    def mock(self, target, **kwargs):
        p = patch(target, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def merged(self, **changes):
        return net.add_network_checks(self.base, sample(**changes))

    def test_all_results_are_scoped_sanitized_and_do_not_refresh_the_deadline(self):
        self.base.finished -= 30
        result = self.merged()
        self.assertEqual(result.finished, self.base.finished)
        self.assertEqual(list(result.checks), list(ALL_LABELS))
        self.assertEqual(list(self.base.checks), list(LABELS))
        self.assertTrue(result.can_open_web())
        self.assertEqual(result.status, STATUS_CLEAN)
        self.assertIn("机房", result.checks["reputation"].detail)
        self.assertIn("一键全检", result.summary())
        self.assertNotIn("未测实际", result.summary())
        for private in (V4, V6, DNS, OTHER):
            self.assertNotIn(private, result.summary() + repr(result) + repr(sample()))
        self.base.finished -= 32
        self.assertFalse(self.merged().can_open_web())

    def test_dual_stack_mismatch_beats_verification_but_certificate_failure_stays_first(self):
        self.base.checks["web"] = Check(STATUS_WARN, "需验证", "challenge")
        result = self.merged(ipv6=net.Route(V6, "CN"))
        self.assertEqual(result.checks["ipv6"].reason, "split")
        self.assertEqual(result.status, STATUS_RISK)
        self.assertIn("地区不一致", result.headline)
        self.assertFalse(result.can_open_web())
        self.base.checks["api"] = Check(STATUS_RISK, "失败", "certificate")
        self.assertIn("证书异常", self.merged(ipv6=net.Route(V6, "CN")).headline)

    def test_explanations_cover_all_rows_and_never_echo_source_data(self):
        for key, check in self.merged().checks.items():
            with self.subTest(key=key):
                self.assertTrue(explain_check(key, check))
        for key, reason, text in (("resolver", "resolver", "跨区"), ("resolver", "incomplete", "超时"),
                                  ("ipv4", "route", "IPv4"), ("ipv6", "incomplete", "超时"),
                                  ("webrtc", "rtc_split", "不同"), ("webrtc", "rtc_visible", "证据不足"),
                                  ("webrtc", "incomplete", "关闭保护"), ("reputation", "abuse", "共享"),
                                  ("web", "certificate", "证书"),
                                  ("api", "region", "官方"), ("web", "challenge", "手动")):
            detail = explain_check(key, Check(STATUS_WARN, "private.example", reason))
            self.assertIn(text, detail)
            self.assertNotIn("private.example", detail)
        self.assertIn("没有", explain_check("ipv6", Check(STATUS_IDLE, "无路由")))

    def test_no_route_differs_from_timeout_and_missing_geolocation(self):
        confirmed = self.merged(ipv6=net.Route(no_route=True),
                                browser=BrowserSample("complete", (V4,), (V4,)))
        self.assertEqual(confirmed.checks["ipv6"].status, STATUS_IDLE)
        self.assertIn("无可用路由", confirmed.checks["ipv6"].detail)
        self.assertEqual(confirmed.status, STATUS_CLEAN)
        for route in (net.Route(), net.Route(V6)):
            result = self.merged(ipv6=route)
            self.assertEqual(result.checks["ipv6"].reason, "incomplete")
            self.assertEqual(result.status, STATUS_WARN)
            self.assertNotIn("无可用路由", result.summary())
        self.assertEqual(self.merged(ipv4=net.Route(OTHER, "US")).checks["ipv4"].reason, "route")
        conflict = self.merged(ipv4=net.Route(V4, "CA"))
        self.assertEqual(conflict.checks["ipv4"].reason, "incomplete")
        self.assertNotEqual(conflict.status, STATUS_RISK)
        self.base.country = ""
        self.assertEqual(self.merged(ipv6=net.Route(V6, "DE")).status, STATUS_RISK)

    def test_dns_cross_region_is_a_warning_and_missing_answers_are_unknown(self):
        self.base.checks["dns"] = Check(STATUS_IDLE, "本地或虚拟解析器，上游未知", "dns_local")
        result = self.merged(resolvers=(net.Route(DNS, "US"), net.Route(OTHER, "DE")))
        self.assertNotIn("上游未知", result.summary())
        self.assertIn("上游未知", self.merged(resolvers=()).summary())
        self.assertEqual(result.status, STATUS_WARN)
        self.assertEqual(result.checks["resolver"].reason, "resolver")
        self.assertIn("DE", result.summary())
        self.assertNotIn(OTHER, result.summary())
        for answers in ((), (net.Route(DNS),), (net.Route(DNS, "US"), net.Route(OTHER))):
            self.assertEqual(self.merged(resolvers=answers).checks["resolver"].reason, "incomplete")

    def test_tor_abuse_and_mismatched_address_have_different_conclusions(self):
        result = self.merged(tor=frozenset({V4}))
        self.assertEqual(result.checks["reputation"].reason, "tor")
        self.assertFalse(result.can_open_web())
        for flag, reason in (("is_tor", "tor"), ("is_abuser", "abuse")):
            result = self.merged(profile={"ip": V4, flag: True})
            self.assertEqual(result.checks["reputation"].reason, reason)
            foreign = self.merged(profile={"ip": OTHER, flag: True, "error": "secret"})
            self.assertEqual(foreign.checks["reputation"].reason, "incomplete")
            self.assertNotIn("secret", foreign.summary())
        missing = self.merged(profile={}, tor=frozenset())
        self.assertNotEqual(missing.status, STATUS_CLEAN)
        self.assertNotIn("未命中", missing.summary())

    def test_browser_and_webrtc_never_compare_different_address_families(self):
        for family_ip in (V4, V6):
            result = self.merged(browser=BrowserSample("complete", (family_ip,), (family_ip,)))
            self.assertEqual(result.checks["webrtc"].status, STATUS_CLEAN)
        unseen = self.merged(browser=BrowserSample("complete", (V4,), (V6,)))
        self.assertEqual(unseen.checks["webrtc"].status, STATUS_WARN)
        self.assertIn("同协议", unseen.checks["webrtc"].detail)
        changed = self.merged(browser=BrowserSample("complete", (OTHER,), (OTHER,)))
        self.assertEqual(changed.checks["browser"].reason, "browser_route")
        self.assertEqual(changed.checks["webrtc"].status, STATUS_CLEAN)
        self.assertEqual(changed.status, STATUS_WARN)

    def test_extra_public_address_blocks_open_even_on_timeout_or_if_some_ips_match(self):
        for state in ("complete", "timeout"):
            for ip in (OTHER, "2001:4860:4860::8888"):
                rtc = BrowserSample(state, (V4, V6), (V4, V6, ip), True, True)
                result = self.merged(browser=rtc)
                self.assertEqual(result.status, STATUS_RISK)
                self.assertEqual(result.checks["webrtc"].reason, "rtc_split")
                self.assertFalse(result.can_open_web())
                self.assertNotIn(ip, result.summary())

    def test_private_ip_mdns_disabled_and_timed_out_are_not_public_leak_verdicts(self):
        local = self.merged(browser=BrowserSample("complete", (V4,), (V4,), local=True))
        self.assertEqual(local.checks["webrtc"].status, STATUS_WARN)
        self.assertIn("内网", local.checks["webrtc"].detail)
        for state in ("complete", "timeout", "error", "unavailable", "unsupported"):
            result = self.merged(browser=BrowserSample(state, (V4,), masked=True))
            self.assertEqual(result.checks["webrtc"].reason, "incomplete")
            self.assertEqual(result.status, STATUS_WARN)
        self.assertEqual(self.merged(browser=BrowserSample()).checks["browser"].reason, "incomplete")

    def test_system_dns_uses_only_nameserver_record_and_excludes_fake_or_local_answers(self):
        with patch.object(net.sys, "platform", "win32"), patch("subprocess.run") as query:
            query.return_value.stdout = "\r\n".join([V6, "198.18.0.1", "10.2.3.4", V6, DNS, OTHER])
            self.assertEqual(net._resolver_ips(time.monotonic() + 4), (V6, DNS))
            cmd = query.call_args.args[0][-1]
            self.assertIn("whoami.ds.akahelp.net.", cmd)
            self.assertIn("-eq 'ns'", cmd)
            self.assertNotIn("-Server", cmd)
            self.assertLessEqual(query.call_args.kwargs["timeout"], 2.5)

    def test_fallback_uses_os_resolver_and_never_geolocates_fake_ip(self):
        with patch.object(net.sys, "platform", "win32"), patch("subprocess.run",
                side_effect=subprocess.TimeoutExpired("powershell", 2)), \
                patch("socket.getaddrinfo") as resolve, patch.object(net, "_json") as fetch:
            resolve.return_value = [(0, 0, 0, "", (ip, 0)) for ip in ("198.18.0.2", "127.0.0.1", DNS, DNS)]
            fetch.return_value = {"ip": DNS, "success": True, "country_code": "us"}
            self.assertEqual(net._resolver_routes(time.monotonic() + 4), (net.Route(DNS, "US"),))
            resolve.assert_called_once_with("whoami.akamai.net.", None, socket.AF_INET, socket.SOCK_STREAM)
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(fetch.call_args.args[0], net.COUNTRY_URL % DNS)

    def test_untrusted_ip_is_not_queried_and_unrelated_geo_replies_are_dropped(self):
        with patch.object(net, "_json") as fetch:
            for address in ("198.19.0.1", "test.example", "::ffff:127.0.0.1", "fe80::1%2",
                            None, "127.0.0.1", "192.168.3.4", "::", "0.0.0.0", "224.0.0.1"):
                self.assertEqual(net._locate(address, 10), net.Route())
            fetch.assert_not_called()
            for data in ({"ip": OTHER, "country_code": "CN", "success": True},
                         {"ip": V4, "country_code": "us", "success": False}, {}):
                fetch.return_value = data
                self.assertEqual(net._locate(V4, time.monotonic() + 1), net.Route(V4))
            fetch.side_effect = socket.timeout()
            self.assertEqual(net._locate(V4, time.monotonic() + 1), net.Route(V4))

    def test_explicit_full_probes_run_concurrently_degrade_individually_and_do_not_upload_ice(self):
        gate = threading.Barrier(6, timeout=2)
        stop = threading.Event()

        def probe(family, deadline):
            gate.wait()
            return (V4, False) if family == socket.AF_INET else (None, True)

        def fetch(url, deadline):
            self.assertLessEqual(deadline - time.monotonic(), 5)
            if url == net.PROFILE_URL:
                gate.wait()
                return {"ip": V4, "is_abuser": False}
            self.assertEqual(url, net.COUNTRY_URL % V4)
            return {"success": True, "ip": V4, "country_code": "US"}

        def resolver(deadline):
            gate.wait()
            raise socket.timeout()

        def browser(page, cancel):
            gate.wait()
            self.assertIs(cancel, stop)
            return BrowserSample("complete", (V4,), (OTHER,))

        self.mock("dkly_ip.env_check._probe_egress", side_effect=probe)
        self.mock("dkly_ip.claude_network._resolver_ips", side_effect=resolver)
        self.mock("dkly_ip.claude_network._json", side_effect=fetch)
        self.mock("dkly_ip.claude_network.get_tor_exits", side_effect=lambda: (gate.wait(), {DNS})[1])
        browser_mock = self.mock("dkly_ip.claude_network.check_browser", side_effect=browser)
        result = net.add_network_checks(self.base, net.run_network_checks("page", stop))
        self.assertEqual(result.checks["webrtc"].reason, "rtc_split")
        self.assertEqual(result.checks["resolver"].reason, "incomplete")
        self.assertEqual(result.checks["ipv4"].status, STATUS_CLEAN)
        self.assertEqual(result.checks["ipv6"].status, STATUS_IDLE)
        stop.set()
        self.assertEqual(net.run_network_checks("page", stop), net.NetworkSample())
        browser_mock.assert_called_once_with("page", stop)
