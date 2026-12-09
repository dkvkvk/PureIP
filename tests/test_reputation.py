import io
import ipaddress
import json
import os
import socket
import unittest
from threading import Barrier, Event
from unittest.mock import patch
from urllib.error import HTTPError

from dkly_ip import api, reputation


AWS = {"ip": "52.198.73.11", "asn": "AS16509", "org": "Amazon.com, Inc.",
       "cc": "JP", "sec": {"hosting": False}}


def response(data):
    return io.BytesIO(json.dumps(data).encode("utf-8"))


def addresses(*codes):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (code, 0)) for code in codes]


class ReputationTests(unittest.TestCase):
    def setUp(self):
        for target in ("urllib.request.urlopen", "socket.socket", "socket.getaddrinfo", "socket.gethostbyaddr"):
            guard = patch(target, side_effect=AssertionError("Unexpected network call: " + target))
            guard.start()
            self.addCleanup(guard.stop)
        self.isolate(patch.dict(os.environ, {"PUREIP_IPAPI_IS_KEY": ""}))
        self.isolate(patch.object(reputation, "_CACHE", reputation.OrderedDict()))
        self.isolate(patch.object(reputation, "_RATE_LIMITS", {}))
        self.isolate(patch.object(reputation, "get_tor_exits", return_value=frozenset()))

    def isolate(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_official_tor_feed_adds_independent_vote_and_local_web_evidence(self):
        info = dict(AWS, hostname="known.example.net", sec={"tor": False})
        with patch.object(reputation, "get_tor_exits", return_value=frozenset((AWS["ip"],))), \
                patch.object(reputation, "_external_source", return_value=None), \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()):
            report = reputation.lookup_reputation(info)
        self.assertTrue(report["tor"])
        self.assertEqual(report["signals"]["tor"]["sources"], ["Tor官方出口库"])
        self.assertEqual(report["sources_ok"], 1)
        self.assertEqual(reputation.cached_web_signals(AWS["ip"]), {"tor"})

    def test_aws_and_other_cloud_asns_override_negative_dkly(self):
        for asn in (16509, 14618, 15169, 396982, 8075, 13335, 14061, 20473, 63949, 24940,
                    16276, 45102, 132203, 31898, 9009, 212238, 60068, 36352, 53667):
            with self.subTest(asn=asn):
                ip = dict(AWS, asn="AS%d organization" % asn, org="Example", conn_type=None)
                report = reputation.build_reputation(ip)
                self.assertEqual(report["line_type"], "datacenter")
                self.assertTrue(report["is_datacenter"])
                self.assertEqual(report["signals"]["hosting"]["hits"], 1)
        report = reputation.build_reputation(AWS)
        self.assertEqual(report["provider"], "Amazon AWS")
        self.assertEqual(report["asn"], 16509)

    def test_organization_word_boundaries_and_named_line_types(self):
        for org in ("TinyVPS Hosting", "Amazon.com, Inc.", "Example Data Center", "Example CDN"):
            with self.subTest(org=org):
                self.assertTrue(reputation.build_reputation(dict(AWS, asn=None, org=org))["is_datacenter"])
        for conn_type, category in (("isp", "residential"), ("mobile", "mobile"),
                                    ("business", "business"), ("government", "institution"),
                                    ("education", "institution"), (None, "unknown")):
            info = dict(AWS, asn=None, org="Cloudless Services", conn_type=conn_type)
            self.assertEqual(reputation.build_reputation(info)["line_type"], category)

    def test_ptr_patterns_and_hostnames_in_primary_source(self):
        cases = {
            "EC2-52-198-73-11.ap-northeast-1.compute.amazonaws.com.": "datacenter",
            "vm.googleusercontent.com": "datacenter", "vps22.example.net": "datacenter",
            "dynamic-42.ftth.example.net": "residential", "pool5.lte.example.net": "residential",
            "notamazonaws.com": "unknown", "myresidential.example.net": "unknown",
            "52.198.73.11": "none", None: "none",
        }
        for ptr, kind in cases.items():
            with self.subTest(ptr=ptr):
                self.assertEqual(reputation.classify_ptr(ptr), kind)
        report = reputation.build_reputation({"ip": AWS["ip"], "reverse": "vps22.example.net",
                                             "conn_type": "isp", "sec": {"hosting": False}})
        self.assertEqual(report["ptr"], "vps22.example.net")
        self.assertTrue(report["is_datacenter"])

    def test_public_feeds_parse_and_cross_check_signals_and_scores(self):
        def fetch(req, *, timeout, context):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 5)
            self.assertIsNotNone(context)
            if req.full_url.startswith("https://api.ipapi.is/"):
                self.assertEqual(req.full_url, "https://api.ipapi.is/?q=52.198.73.11")
                self.assertEqual(req.get_header("Authorization"), "Bearer isolated-key")
                return response({"ip": AWS["ip"], "is_vpn": True, "is_proxy": False, "is_tor": False,
                                 "is_abuser": False, "is_crawler": "Googlebot", "is_mobile": False,
                                 "datacenter": {"datacenter": "Amazon AWS"},
                                 "company": {"type": "hosting", "abuser_score": "0.023 (Elevated)"},
                                 "asn": {"asn": 16509, "type": "hosting", "abuser_score": "0.11 (High)"}})
            self.assertIn("http://ip-api.com/json/52.198.73.11?", req.full_url)
            self.assertIsNone(req.get_header("Authorization"))
            return response({"query": AWS["ip"], "status": "success", "mobile": False, "proxy": True,
                             "hosting": True, "reverse": "ec2-52-198-73-11.compute.amazonaws.com"})

        base = dict(AWS, reverse="vps.example.net", sec={"vpn": True, "proxy": False, "hosting": False})
        with patch.dict(os.environ, {"PUREIP_IPAPI_IS_KEY": "isolated-key"}), \
                patch("urllib.request.urlopen", side_effect=fetch), \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()):
            report = reputation.lookup_reputation(base)
        self.assertEqual(report["sources_ok"], 3)
        self.assertEqual(report["sources_total"], 3)
        self.assertEqual(report["signals"]["hosting"]["hits"], 3)
        self.assertEqual(report["signals"]["proxy"]["hits"], 1)
        self.assertEqual(report["signals"]["vpn"]["hits"], 2)
        self.assertEqual(report["signals"]["vpn"]["reported"], 2)
        self.assertEqual(report["signals"]["crawler"]["sources"], ["ipapi.is"])
        self.assertEqual(report["abuser_score"], {"label": "High", "value": "0.11", "rank": 3})

    def test_anonymous_ipapi_missing_fields_are_unknown_but_metadata_matches(self):
        def fetch(req, **_kwargs):
            if "api.ipapi.is" in req.full_url:
                return response({"ip": AWS["ip"], "company": "AMAZON TECHNOLOGIES INC.",
                                 "asn": "AS16509 AMAZON-02", "country": "Japan"})
            raise socket.timeout()

        info = {"ip": AWS["ip"], "source": "public"}
        with patch("urllib.request.urlopen", side_effect=fetch), \
                patch("socket.gethostbyaddr", side_effect=socket.herror()), \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()):
            report = reputation.lookup_reputation(info)
        self.assertEqual(report["sources"], ["ipapi.is"])
        self.assertEqual(report["provider"], "Amazon AWS")
        self.assertEqual(report["signals"]["vpn"]["reported"], 0)
        self.assertIsNone(report["abuser_score"])

    def test_four_lookup_groups_are_concurrent_and_ptr_fallback_is_used(self):
        barrier = Barrier(4, timeout=3)

        def fetch(*args, **kwargs):
            barrier.wait()
            raise socket.timeout()

        def reverse(ip):
            barrier.wait()
            return "ec2-52-198-73-11.compute.amazonaws.com.", [], [ip]

        def lists(*args, **kwargs):
            barrier.wait()
            return reputation._dnsbl_summary(2)

        with patch("urllib.request.urlopen", side_effect=fetch), patch("socket.gethostbyaddr", side_effect=reverse), \
                patch.object(reputation, "check_dnsbl", side_effect=lists):
            report = reputation.lookup_reputation({"ip": AWS["ip"], "conn_type": "isp"})
        self.assertEqual(report["sources"], ["dklyIPdatabase"])
        self.assertTrue(report["is_datacenter"])
        self.assertEqual(report["ptr_type"], "datacenter")
        self.assertEqual(report["dnsbl"]["checked"], 2)

    def test_timeout_keeps_fast_result_and_does_not_wait_for_system_ptr(self):
        block, ended = Event(), Event()

        def reverse(ip):
            block.wait(3)
            ended.set()
            return "vps.example.net", [], [ip]

        def fetch(req, **_kwargs):
            if req.full_url.startswith("https:"):
                return response({"ip": AWS["ip"], "company": "Example"})
            raise socket.timeout()

        try:
            with patch("urllib.request.urlopen", side_effect=fetch), \
                    patch("socket.gethostbyaddr", side_effect=reverse), \
                    patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()):
                report = reputation.lookup_reputation(AWS, timeout=0.5)
                self.assertEqual(report["sources"], ["dklyIPdatabase", "ipapi.is"])
                self.assertEqual(report["ptr_type"], "none")
                self.assertFalse(ended.is_set())
        finally:
            block.set()
            self.assertTrue(ended.wait(2))

    def test_successes_cached_for_ten_minutes_and_refresh_can_bypass(self):
        def fetch(req, **_kwargs):
            return response({"ip": AWS["ip"], "status": "success"})

        info = dict(AWS, hostname="known.example.net")
        with patch("urllib.request.urlopen", side_effect=fetch) as net, \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()) as dnsbl:
            reputation.lookup_reputation(info)
            reputation.lookup_reputation(info)
            self.assertEqual(net.call_count, 2)
            reputation.lookup_reputation(info, use_cache=False)
            self.assertEqual(net.call_count, 4)
            for cache_key, (_, value) in reputation._CACHE.copy().items():
                reputation._CACHE[cache_key] = 0, value
            reputation.lookup_reputation(info)
            self.assertEqual(net.call_count, 6)
            self.assertEqual(dnsbl.call_count, 4)

    def test_http_rate_limits_and_mismatched_ip_do_not_count_as_success(self):
        def fetch(req, **_kwargs):
            if "api.ipapi.is" in req.full_url:
                raise HTTPError(req.full_url, 429, "limited", {"Retry-After": "120"}, io.BytesIO())
            return response({"status": "success", "query": "1.1.1.1", "hosting": True})

        with patch("urllib.request.urlopen", side_effect=fetch) as net, \
                patch.object(reputation, "check_dnsbl", return_value=reputation._dnsbl_summary()):
            info = dict(AWS, hostname="known.example.net")
            for _ in range(2):
                self.assertEqual(reputation.lookup_reputation(info, use_cache=False)["sources_ok"], 1)
            self.assertEqual(net.call_count, 3)

    def test_dnsbl_counts_only_documented_answers_and_validates_negative_lookup(self):
        def resolve(name, _, family, socktype):
            self.assertEqual((family, socktype), (socket.AF_INET, socket.SOCK_STREAM))
            prefix, _, zone = name.partition("zen.") if "zen." in name else ("", "", name)
            if zone == "spamhaus.org.":
                self.assertEqual(prefix, "11.73.198.52.")
                return addresses("127.0.0.2", "127.0.0.11")
            if name.endswith("bl.spamcop.net."):
                return addresses("127.0.0.2")
            if name.endswith("b.barracudacentral.org."):
                return addresses("203.0.113.2")
            if name == "2.0.0.127.psbl.surriel.com.":
                return addresses("127.0.0.2")
            raise socket.gaierror(socket.EAI_NONAME, "not found")

        with patch("socket.getaddrinfo", side_effect=resolve) as dns:
            result = reputation.check_dnsbl(AWS["ip"])
        self.assertEqual(result["checked"], 3)
        self.assertEqual(result["total"], 5)
        self.assertEqual(result["hits"], ["Spamhaus", "SpamCop"])
        self.assertEqual(result["answers"]["Spamhaus"], ["127.0.0.11", "127.0.0.2"])
        self.assertEqual(len(result["skipped"]), 2)
        self.assertEqual(result["status"], "listed")
        self.assertEqual(dns.call_count, 7)

    def test_spamhaus_query_errors_never_count_even_with_mixed_answers(self):
        for code in reputation.DNSBL_ERRORS:
            with self.subTest(code=code):
                def resolve(name, *_args):
                    if name.endswith("zen.spamhaus.org."):
                        return addresses("127.0.0.2", code)
                    raise socket.gaierror(socket.EAI_NONAME, "not found")
                with patch("socket.getaddrinfo", side_effect=resolve):
                    result = reputation.check_dnsbl(AWS["ip"])
                self.assertEqual(result["checked"], 0)
                self.assertEqual(result["hits"], [])
                self.assertEqual(result["status"], "skipped")
                self.assertIn(code, result["skipped"][0])

    def test_spamhaus_reserved_code_is_not_listed(self):
        def resolve(name, *_args):
            if name.endswith("zen.spamhaus.org."):
                return addresses("127.0.0.8")
            raise socket.gaierror(socket.EAI_NONAME, "not found")

        with patch("socket.getaddrinfo", side_effect=resolve):
            result = reputation.check_dnsbl(AWS["ip"])
        self.assertEqual(result["hits"], [])
        self.assertIn("127.0.0.8", result["skipped"][0])

    def test_dnsbl_refused_positive_control_is_skipped_and_ipv6_is_explicit(self):
        def resolve(name, *_args):
            if name == "2.0.0.127.zen.spamhaus.org.":
                return addresses("127.255.255.254")
            raise socket.gaierror(socket.EAI_NONAME, "not found")

        with patch("socket.getaddrinfo", side_effect=resolve) as dns:
            result = reputation.check_dnsbl(AWS["ip"])
            self.assertIn("未授权", result["skipped"][0])
            ipv6 = reputation.check_dnsbl("2001:4860::8888")
            self.assertIn("IPv4", ipv6["detail"])
            self.assertEqual(dns.call_count, 10)
        self.assertEqual(reputation.check_dnsbl("192.168.0.1")["status"], "skipped")

    def test_dkly_failure_retains_explicit_target_or_uses_public_self_echo(self):
        with patch.object(reputation, "lookup_ip", side_effect=api.ApiError("offline", "NETWORK")) as dkly, \
                patch("urllib.request.urlopen", return_value=response({"ip": AWS["ip"]})) as net:
            explicit = reputation.lookup_assessment_ip(AWS["ip"], "dkly-test")
            egress = reputation.lookup_assessment_ip("", "dkly-test")
            self.assertEqual(explicit, egress)
            self.assertEqual(explicit["source"], "public")
            self.assertEqual(ipaddress.ip_address(explicit["ip"]), ipaddress.ip_address(AWS["ip"]))
            net.assert_called_once()
            self.assertEqual(net.call_args.args[0].full_url, "https://api64.ipify.org?format=json")
            self.assertIsNone(net.call_args.args[0].get_header("X-api-key"))
            self.assertEqual(dkly.call_args.kwargs["timeout"], 5)
