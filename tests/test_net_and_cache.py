import gc
import io
import ssl
import threading
import unittest
import urllib.error
import weakref
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from dkly_ip import __version__, api, env_check, net, reputation, threat_feeds, updater, web_guard
from dkly_ip.cache import TTLCache, clear_all_caches


class NetworkTests(unittest.TestCase):
    def setUp(self):
        context_state = patch.object(net, "_context", None)
        context_state.start()
        self.addCleanup(context_state.stop)

    def test_ssl_context_reuses_verified_client_context_and_eof_option(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.object(net.ssl, "create_default_context", return_value=context) as create:
            self.assertIs(net.get_ssl_context(), context)
            self.assertIs(net.get_ssl_context(), context)
        create.assert_called_once_with()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        option = getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
        self.assertEqual(context.options & option, option)

    def test_first_call_is_thread_safe_across_eight_workers(self):
        context = Mock(options=0)
        gate = threading.Barrier(8)

        def get_context(_):
            gate.wait(3)
            return net.get_ssl_context()

        with patch.object(net.ssl, "create_default_context", return_value=context) as create:
            with ThreadPoolExecutor(max_workers=8) as workers:
                self.assertEqual(list(workers.map(get_context, range(8))), [context] * 8)
        create.assert_called_once_with()

    def test_failed_context_initialization_can_retry(self):
        context = Mock(options=0)
        with patch.object(net.ssl, "create_default_context", side_effect=[OSError("trust store"), context]):
            with self.assertRaises(OSError):
                net.get_ssl_context()
            self.assertIs(net.get_ssl_context(), context)

    def test_network_backends_use_shared_context_and_user_agent(self):
        for module in (api, env_check, reputation, threat_feeds, updater, web_guard):
            with self.subTest(backend=module.__name__):
                self.assertIs(module._ssl_context, net.get_ssl_context)
        self.assertEqual(net.USER_AGENT, "PureIP/" + __version__)
        self.assertEqual(api.UA, net.USER_AGENT)
        self.assertEqual(updater.USER_AGENT, net.USER_AGENT)

    def test_read_accepts_body_at_the_byte_limit(self):
        self.assertEqual(net.read_bounded(io.BytesIO(b"1234"), 4), b"1234")

    def test_oversized_read_is_rejected_after_one_extra_byte(self):
        response = io.BytesIO(b"12345678")
        with self.assertRaises(ValueError):
            net.read_bounded(response, 4)
        self.assertEqual(response.tell(), 5)

    def test_transient_failures_and_certificate_errors_are_distinct(self):
        self.assertTrue(net.is_transient_transport_error(urllib.error.URLError(ConnectionResetError())))
        self.assertTrue(net.is_transient_transport_error(OSError("UNEXPECTED_EOF")))
        self.assertFalse(net.is_transient_transport_error(urllib.error.URLError(ssl.SSLCertVerificationError())))
        self.assertFalse(net.is_transient_transport_error(OSError("unrelated")))

    def test_api_has_a_bounded_response_even_for_successful_http(self):
        body = io.BytesIO(b"a" * (2 * 1024 * 1024 + 1))
        with patch("urllib.request.urlopen", return_value=body):
            with self.assertRaises(api.ApiError) as error:
                api.lookup_dns("oversize.example")
        self.assertEqual(error.exception.code, "BAD_RESPONSE")

    def test_rdap_cache_is_shared_across_different_request_timeouts(self):
        env_check._RDAP.clear()
        self.addCleanup(env_check._RDAP.clear)
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"country":"US"}')) as fetch:
            first = env_check._rdap_network("8.8.4.4", 2)
            self.assertEqual(env_check._rdap_network("8.8.4.4", 5), first)
        fetch.assert_called_once()

    def test_oversized_feed_degrades_without_parsing(self):
        parser = Mock()
        feed = threat_feeds.TextFeed("https://feed.example", parser, (), 60, 3)
        body = io.BytesIO(b"a" * (4 * 1024 * 1024 + 1))
        with patch("urllib.request.urlopen", return_value=body) as fetch:
            self.assertEqual(feed.get(), ())
            self.assertEqual(feed.get(), ())
        fetch.assert_called_once()
        parser.assert_not_called()


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.now = 10.0
        self.cache = TTLCache(2, 10, clock=lambda: self.now)

    def test_reads_refresh_recency_before_capacity_eviction(self):
        self.cache.set("first", 1)
        self.cache.set("second", 2)
        self.assertEqual(self.cache.get("first"), 1)
        self.cache.set("third", 3)
        self.assertIsNone(self.cache.get("second"))
        self.assertEqual(len(self.cache), 2)

    def test_expired_entry_is_not_returned_at_its_deadline(self):
        self.cache.set("old", 1)
        self.now = 20
        self.assertEqual(self.cache.get("old", "missing"), "missing")

    def test_expired_entry_is_reclaimed_before_an_older_live_entry(self):
        self.cache.set("live", 1)
        self.cache.set("short", 2, ttl=2)
        self.now = 13
        self.cache.set("new", 3)
        self.assertEqual(self.cache.get("live"), 1)
        self.assertIsNone(self.cache.get("short"))

    def test_replacing_existing_key_renews_ttl_without_evicting_another(self):
        self.cache.set("first", 1)
        self.cache.set("second", 2)
        self.now = 15
        self.cache.set("first", 3)
        self.assertEqual(self.cache.get("second"), 2)
        self.now = 21
        self.assertEqual(self.cache.get("first"), 3)
        self.assertIsNone(self.cache.get("second"))

    def test_read_does_not_extend_time_to_live(self):
        self.cache.set("once", "kept")
        self.now = 19
        self.assertEqual(self.cache.get("once"), "kept")
        self.now = 20
        self.assertIsNone(self.cache.get("once"))

    def test_falsey_results_are_cached(self):
        self.cache.set("empty", ())
        self.cache.set("false", False)
        self.assertEqual(self.cache.get("empty", "missing"), ())
        self.assertIs(self.cache.get("false", "missing"), False)

    def test_cache_rejects_invalid_capacity_or_lifetime(self):
        for capacity, ttl in ((0, 10), (1, 0), (1, -1)):
            with self.subTest(capacity=capacity, ttl=ttl), self.assertRaises(ValueError):
                TTLCache(capacity, ttl)

    def test_length_prunes_entries_past_their_ttl(self):
        self.cache.set("expiring", 1, ttl=1)
        self.cache.set("valid", 2)
        self.now = 12
        self.assertEqual(len(self.cache), 1)

    def test_capacity_is_bounded_under_concurrent_use(self):
        def write(key):
            self.cache.set(key, key)
            return len(self.cache)

        with ThreadPoolExecutor(max_workers=8) as workers:
            self.assertLessEqual(max(workers.map(write, range(200))), 2)
        self.assertEqual(len(self.cache), 2)

    def test_clear_all_caches_includes_network_backends_and_feeds(self):
        caches = (self.cache, api._CACHE, env_check._RDAP, reputation._CACHE,
                  web_guard._urls, web_guard._endpoints, threat_feeds._TOR._cache, web_guard._OPENPHISH._cache)
        for cache in caches:
            cache.set("fixture", 1)
        clear_all_caches()
        self.assertTrue(all(len(cache) == 0 for cache in caches))

    def test_registry_does_not_keep_discarded_cache_instances_alive(self):
        cache = TTLCache(1, 30)
        ref = weakref.ref(cache)
        del cache
        gc.collect()
        self.assertIsNone(ref())
