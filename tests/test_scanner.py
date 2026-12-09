import io
import json
import threading
import unittest
from unittest.mock import patch

from dkly_ip import api
from dkly_ip.api import ApiError
from dkly_ip.scanner import (
    SCAN_LIMIT,
    extract_ips_with_counts,
    filter_scan_entries,
    is_local_ip,
    scan_ips_batch,
    summarize_scan,
)
from dkly_ip.status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN


def _fake_info(ip, *, cc="US", city="New York", asn=7922, org="Comcast Cable",
               conn_type="isp", sec=None):
    return {
        "ip": ip,
        "cc": cc,
        "country": cc,
        "region": "",
        "city": city,
        "asn": asn,
        "org": org,
        "route": "",
        "conn_type": conn_type,
        "sec": sec or {},
    }


class ScannerTests(unittest.TestCase):
    def setUp(self):
        api.clear_cache()
        self.addCleanup(api.clear_cache)
        batch_limit = patch.object(api, "_batch_retry_at", 0.0)
        batch_limit.start()
        self.addCleanup(batch_limit.stop)
        tor = patch("dkly_ip.scanner.get_tor_exits", return_value=frozenset())
        tor.start()
        self.addCleanup(tor.stop)
        network = patch("urllib.request.urlopen", side_effect=AssertionError("Test must mock networking"))
        network.start()
        self.addCleanup(network.stop)
    def test_extract_ips_with_counts_frequency_and_local_filter(self):
        log = (
            "127.0.0.1 - GET /health\n"
            "192.168.1.10 - GET /admin\n"
            "IP:185.220.101.1:443 POST /login\n"
            "185.220.101.1 POST /login\n"
            "185.220.101.1 POST /login\n"
            "73.162.0.1 GET /\n"
            "addr:2001:0db8::1 GET /\n"
            "2001:db8::1 GET /\n"
            "::1 GET /\n"
        )
        ips, counts, skipped = extract_ips_with_counts(log, exclude_local=True)
        self.assertEqual(skipped, 3)
        self.assertEqual(ips, ["185.220.101.1", "2001:0db8::1", "73.162.0.1"])
        self.assertEqual(counts, {"185.220.101.1": 3, "2001:0db8::1": 2, "73.162.0.1": 1})

        ips_all, counts_all, skipped_none = extract_ips_with_counts(log, exclude_local=False)
        self.assertEqual(skipped_none, 0)
        self.assertIn("127.0.0.1", ips_all)
        self.assertEqual(counts_all["192.168.1.10"], 1)

    def test_is_local_ip(self):
        for addr in ("127.0.0.1", "10.0.0.5", "192.168.0.1", "172.16.5.1", "::1", "fe80::1"):
            self.assertTrue(is_local_ip(addr))
        for addr in ("8.8.8.8", "73.162.0.1", "185.220.101.1", "2001:db8::1"):
            self.assertFalse(is_local_ip(addr))

    def test_scan_ips_batch_keyless_sorts_and_summarizes(self):
        fixture = {
            "73.162.0.1": _fake_info("73.162.0.1", cc="US", asn=7922, org="Comcast Cable", conn_type="isp"),
            "52.198.73.11": _fake_info("52.198.73.11", cc="JP", asn=16509, org="Amazon.com, Inc.",
                                       conn_type="hosting", sec={"hosting": True}),
            "185.220.101.1": _fake_info("185.220.101.1", cc="DE", asn=205100, org="F3 Netze e.V.",
                                        conn_type="hosting", sec={"tor": True, "hosting": True}),
        }

        def fake_lookup(ip, api_key=None, use_cache=False, timeout=None):
            if ip == "1.2.3.4":
                raise ApiError("查询超时", "TIMEOUT")
            return fixture[ip]

        progress = []
        with patch("dkly_ip.scanner.lookup_ip", side_effect=fake_lookup), \
                patch("dkly_ip.scanner.lookup_keyless_batch", side_effect=ApiError("限流", "HTTP_429")):
            res = scan_ips_batch(
                ["73.162.0.1", "52.198.73.11", "185.220.101.1", "1.2.3.4"],
                counts={"185.220.101.1": 12, "52.198.73.11": 4, "73.162.0.1": 1, "1.2.3.4": 2},
                progress_cb=lambda d, t: progress.append((d, t)),
                max_workers=2,
            )

        self.assertFalse(res["cancelled"])
        self.assertEqual([e["ip"] for e in res["entries"]],
                         ["185.220.101.1", "52.198.73.11", "73.162.0.1", "1.2.3.4"])
        self.assertEqual([e["level"] for e in res["entries"]],
                         [STATUS_RISK, STATUS_WARN, STATUS_CLEAN, "error"])
        self.assertEqual(progress[-1], (4, 4))

        s = res["summary"]
        self.assertEqual((s["total"], s["risk"], s["warn"], s["clean"], s["error"]), (4, 1, 1, 1, 1))
        self.assertEqual(s["total_hits"], 19)
        self.assertEqual(len(filter_scan_entries(res["entries"], "risk")), 1)
        self.assertEqual(len(filter_scan_entries(res["entries"], "warn_risk")), 2)
        self.assertEqual(len(filter_scan_entries(res["entries"], "clean")), 1)

    def test_keyless_sends_one_post_for_100_and_reuses_cached_rows(self):
        ips = ["8.8.8.%d" % i for i in range(1, 101)]
        rows = [{"query": ip, "status": "success", "country": "United States", "countryCode": "US",
                 "regionName": "Example", "city": "Example City", "timezone": "America/New_York",
                 "as": "AS16509 Amazon", "org": "Amazon", "hosting": True, "proxy": False} for ip in ips]
        with patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(rows).encode())) as fetch:
            first = scan_ips_batch(ips)
            second = scan_ips_batch(ips)
        self.assertEqual(first, second)
        fetch.assert_called_once()
        request = fetch.call_args.args[0]
        self.assertEqual(request.full_url, api.KEYLESS_BATCH_URL)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(json.loads(request.data), ips)
        info = first["entries"][0]["info"]
        self.assertEqual((info["cc"], info["region"], info["city"], info["tz"], info["asn"]),
                         ("US", "Example", "Example City", "America/New_York", 16509))
        self.assertTrue(info["sec"]["hosting"])

    def test_batch_helper_chunks_and_omits_failed_or_wrong_rows(self):
        ips = ["8.8.8.%d" % i for i in range(1, 103)]
        def respond(req, **kwargs):
            chunk = json.loads(req.data)
            return io.BytesIO(json.dumps([{"status": "success", "query": i} for i in chunk]
                                         + [{"status": "success", "query": "9.9.9.9"}]).encode())
        with patch("urllib.request.urlopen", side_effect=respond) as net:
            self.assertEqual(set(api.lookup_keyless_batch(ips)), set(ips))
        self.assertEqual([len(json.loads(call.args[0].data)) for call in net.call_args_list], [100, 2])

    def test_partial_batch_only_retries_missing_and_applies_tor_feed(self):
        with patch("dkly_ip.scanner.lookup_keyless_batch", return_value={"8.8.8.8": _fake_info("8.8.8.8")}), \
                patch("dkly_ip.scanner.lookup_ip", side_effect=ApiError("离线", "NETWORK")) as fallback, \
                patch("dkly_ip.scanner.get_tor_exits", return_value=frozenset(("185.220.101.1",))):
            result = scan_ips_batch(["8.8.8.8", "185.220.101.1"])
        fallback.assert_called_once_with("185.220.101.1", None, use_cache=True, timeout=5)
        tor = result["entries"][0]
        self.assertTrue(tor["info"]["sec"]["tor"])
        self.assertEqual(tor["level"], STATUS_RISK)
        self.assertTrue(any("Tor官方出口库" in item for item in tor["reasons"]))

    def test_scan_ips_batch_keyed_chunks_and_cancel(self):
        ips = ["203.0.113.%d" % i for i in range(1, 13)]
        calls = []

        def fake_bulk(chunk, api_key):
            calls.append(list(chunk))
            return [(ip, _fake_info(ip), None) for ip in chunk]

        with patch("dkly_ip.scanner.lookup_bulk", side_effect=fake_bulk):
            res = scan_ips_batch(ips, api_key="test-key")
        self.assertEqual([len(c) for c in calls], [10, 2])
        self.assertEqual(len(res["entries"]), 12)

        cancel = threading.Event()
        calls.clear()

        def fake_bulk_cancel(chunk, api_key):
            calls.append(list(chunk))
            cancel.set()
            return [(ip, _fake_info(ip), None) for ip in chunk]

        with patch("dkly_ip.scanner.lookup_bulk", side_effect=fake_bulk_cancel):
            res_cancel = scan_ips_batch(ips, api_key="test-key", cancel_event=cancel)
        self.assertTrue(res_cancel["cancelled"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(res_cancel["entries"]), 10)

    def test_scan_ips_batch_rejects_over_limit(self):
        ips = ["203.0.113.%d" % i for i in range(1, SCAN_LIMIT + 2)]
        with self.assertRaises(ApiError) as ctx:
            scan_ips_batch(ips)
        self.assertEqual(ctx.exception.code, "TOO_MANY")

    def test_summarize_scan_top_countries_and_asns(self):
        entries = [
            {"ip": "1.1.1.1", "count": 5, "level": STATUS_WARN, "score": 30,
             "cc": "US", "asn": 13335, "org": "Cloudflare"},
            {"ip": "1.0.0.1", "count": 2, "level": STATUS_WARN, "score": 30,
             "cc": "US", "asn": 13335, "org": "Cloudflare"},
            {"ip": "52.198.73.11", "count": 1, "level": STATUS_WARN, "score": 30,
             "cc": "JP", "asn": 16509, "org": "Amazon"},
        ]
        summary = summarize_scan(entries)
        self.assertEqual(summary["top_countries"][0], ("US", 2))
        self.assertEqual(summary["top_asns"][0][1], 2)


if __name__ == "__main__":
    unittest.main()
