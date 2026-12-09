import threading
import unittest
from unittest.mock import patch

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

        def fake_lookup(ip, api_key=None, use_cache=False):
            if ip == "1.2.3.4":
                raise ApiError("查询超时", "TIMEOUT")
            return fixture[ip]

        progress = []
        with patch("dkly_ip.scanner.lookup_ip", side_effect=fake_lookup):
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
