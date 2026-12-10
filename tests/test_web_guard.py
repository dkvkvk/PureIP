import io
import ipaddress
import socket
import ssl
import time
import unittest
from unittest.mock import MagicMock, patch

from dkly_ip import threat_feeds, web_guard as guard
from dkly_ip.cache import TTLCache


class WebGuardTests(unittest.TestCase):
    def setUp(self):
        for patcher in (
            patch.object(guard, "_urls", TTLCache(256, 600)),
            patch.object(guard, "_endpoints", TTLCache(256, 600)),
            patch.object(guard, "get_tor_exits", return_value=frozenset()),
            patch.object(guard, "cached_web_signals", return_value=frozenset()),
            patch.object(guard._OPENPHISH, "get", return_value=guard.parse_phishing_feed(
                ["https://listed.example/signin", "https://docs.google.com/suspicious?x=1"])),
            patch("socket.socket", side_effect=AssertionError("Unexpected live socket")),
            patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected live DNS")),
            patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected live request")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_feed_exact_url_and_host_match_and_shared_hosts_are_url_specific(self):
        for url in ("https://listed.example/signin#fragment", "http://listed.example/elsewhere",
                    "https://docs.google.com/suspicious?x=1"):
            with self.subTest(url=url):
                result = guard.analyze_url(url, check_tls=False, check_ip=False)
                self.assertTrue(result["feed_hit"])
                self.assertEqual((result["score"], result["level"]), (100, "risk"))
        clean = guard.analyze_url("https://docs.google.com/normal", check_tls=False, check_ip=False)
        self.assertEqual(clean["level"], "clean")
        self.assertFalse(clean["feed_hit"])

    def test_heuristic_lookalikes_credentials_ip_and_sensitive_http(self):
        for url, hint in (
            ("https://xn--pple-43d.example", "Punycode"),
            ("https://apple.com@lookalike.example", "@"),
            ("http://8.8.8.8", "裸公网 IP"),
            ("https://secure.paypal.check.login.bad.xyz/verify", "品牌"),
            ("http://real.example/%6cogin", "明文"),
            ("https://verify.bad.zip", "后缀"),
        ):
            with self.subTest(url=url):
                result = guard.analyze_url(url, check_tls=False, check_ip=False)
                self.assertIn(result["level"], ("warn", "risk"))
                self.assertTrue(any(hint in reason for reason in result["reasons"]))
        official = guard.analyze_url("https://accounts.google.com/signin", check_tls=False, check_ip=False)
        self.assertEqual(official["score"], 0)
        lookalike = guard.analyze_url("https://paypaI.paypal.bad.xyz/verify", check_tls=False, check_ip=False)
        self.assertEqual(lookalike["level"], "risk")

    def test_tls_verification_failures_are_classified(self):
        for code, text in ((10, "过期"), (18, "自签名"), (62, "域名不匹配"), (20, "信任链")):
            exc = ssl.SSLCertVerificationError(1, "certificate verify failed")
            exc.verify_code = code
            raw = MagicMock()
            raw.__enter__.return_value = raw
            context = MagicMock()
            context.wrap_socket.side_effect = exc
            with self.subTest(code=code), patch("socket.socket", return_value=raw), \
                    patch.object(guard, "_resolve", return_value=[ipaddress.ip_address("8.8.8.8")]), \
                    patch.object(guard.time, "monotonic", return_value=255.99999999999997), \
                    patch.object(guard, "_ssl_context", return_value=context):
                result = guard.analyze_url("https://tls.example", use_cache=False)
            self.assertIn(text, result["tls_detail"])
            self.assertEqual(result["level"], "risk")
            raw.connect.assert_called_once_with(("8.8.8.8", 443))
            context.wrap_socket.assert_called_once_with(raw, server_hostname="tls.example")
            self.assertEqual([args[0] for args, _ in raw.settimeout.call_args_list], [3.0, 3.0])

    def test_tls_uses_public_pinned_address_and_ignores_fake_ip(self):
        dns_results = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.1.8", 443)),
                       (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with patch("socket.getaddrinfo", return_value=dns_results):
            result = guard.analyze_url("https://fake.example")
        self.assertEqual(result["score"], 0)
        self.assertIn("Fake-IP", result["ip_detail"])
        socket.socket.assert_not_called()
        for url in ("http://198.18.1.2", "http://127.0.0.1", "https://localhost", "http://[::ffff:127.0.0.1]"):
            self.assertTrue(guard.analyze_url(url)["skipped"])

    def test_cdn_hosting_signals_are_ignored_and_local_tor_signals_count(self):
        with patch.object(guard, "_inspect_endpoint", return_value=(("1.1.1.1",), "验证通过", False)), \
                patch.object(guard, "cached_web_signals", return_value={"hosting", "datacenter", "vpn"}):
            cdn = guard.analyze_url("https://cdn.example", use_cache=False)
        self.assertEqual(cdn["score"], 0)
        with patch.object(guard, "_inspect_endpoint", return_value=(("1.1.1.1",), "验证通过", False)), \
                patch.object(guard, "get_tor_exits", return_value=frozenset(("1.1.1.1",))), \
                patch.object(guard, "cached_web_signals", return_value={"tor", "dnsbl"}):
            result = guard.analyze_url("https://cdn.example", use_cache=False)
        self.assertEqual((result["score"], result["level"]), (80, "risk"))
        self.assertIn("Tor", result["ip_detail"])

    def test_url_cache_and_endpoint_cache_use_separate_keys_and_expire(self):
        with patch.object(guard, "_inspect_endpoint", return_value=(("1.1.1.1",), "验证通过", False)) as inspect:
            first = guard.analyze_url("https://cache.example/a#one")
            first["reasons"].append("tampered")
            second = guard.analyze_url("https://cache.example/a#two")
            third = guard.analyze_url("https://cache.example/b")
            self.assertEqual((second["reasons"], third["reasons"]), ([], []))
            inspect.assert_called_once()
            with patch.object(guard.time, "monotonic", return_value=guard.time.monotonic() + 601):
                guard.analyze_url("https://cache.example/a")
            self.assertEqual(inspect.call_count, 2)

    def test_whitelist_domain_boundaries_and_validation(self):
        allowed = ["Example.COM.", "例子.cn", "localhost", "https://foo.example", None]
        self.assertEqual(guard.whitelist_domains(allowed), {"example.com", "xn--fsqu00a.cn"})
        self.assertTrue(guard.is_whitelisted("LOGIN.EXAMPLE.COM", allowed))
        self.assertFalse(guard.is_whitelisted("notexample.com", allowed))
        self.assertFalse(guard.is_whitelisted("example.com.bad.test", allowed))

    def test_credential_and_listed_pages_do_not_connect_to_target(self):
        with patch.object(guard, "_inspect_endpoint") as endpoint:
            guard.analyze_url("https://listed.example/login")
            guard.analyze_url("https://private@unlisted.example/auth")
        endpoint.assert_not_called()


class FeedTests(unittest.TestCase):
    def test_official_tor_feed_parses_canonical_values_and_caches_six_hours(self):
        feed = threat_feeds.TextFeed("https://check.torproject.org/torbulkexitlist",
                                     threat_feeds.parse_tor_exits, frozenset(), 21600, 4)
        with patch("urllib.request.urlopen", side_effect=lambda *_a, **_k: io.BytesIO(
                b"# comment\n185.220.101.1\n2001:4860:0::8888\ninvalid\n")) as net:
            expected = frozenset(("185.220.101.1", "2001:4860::8888"))
            self.assertEqual(feed.get(), expected)
            self.assertEqual(feed.get(), expected)
            net.assert_called_once()
            self.assertEqual(net.call_args.kwargs["timeout"], 4)
            self.assertEqual(net.call_args.args[0].full_url, "https://check.torproject.org/torbulkexitlist")
            with patch.object(time, "monotonic", return_value=time.monotonic() + 21601):
                self.assertEqual(feed.get(), expected)
            self.assertEqual(net.call_count, 2)

    def test_openphish_fetch_is_fixed_with_timeout_and_failure_is_empty(self):
        feed = threat_feeds.TextFeed("https://openphish.com/feed.txt", guard.parse_phishing_feed,
                                     (frozenset(), frozenset()), 7200, 5)
        with patch("urllib.request.urlopen", side_effect=socket.timeout) as net:
            self.assertEqual(feed.get(), (frozenset(), frozenset()))
            self.assertEqual(feed.get(), (frozenset(), frozenset()))
            net.assert_called_once()
            self.assertEqual(net.call_args.kwargs["timeout"], 5)
            self.assertEqual(net.call_args.args[0].full_url, "https://openphish.com/feed.txt")
