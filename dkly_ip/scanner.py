"""入站日志 IP 频次提取、大批量并发风险扫描与统计汇总。"""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress

from .api import ApiError, BULK_LIMIT, lookup_bulk, lookup_ip, lookup_keyless_batch
from .status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN, compute_risk_score
from .threat_feeds import get_tor_exits, mark_tor, tor_match
from .validate import _IP_TOKEN, is_ip

SCAN_LIMIT = 100

_LEVEL_ORDER = {
    STATUS_RISK: 0,
    STATUS_WARN: 1,
    STATUS_CLEAN: 2,
    "error": 3,
}

_LOCAL_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def is_local_ip(text) -> bool:
    """判断是否为内网、回环、链路本地或组播地址（日志排查通常忽略）。"""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETWORKS)


def extract_ips_with_counts(text, exclude_local=False):
    """从日志或任意文本中提取合法 IP 并统计出现频次，按频次降序返回 (ips, counts, skipped_local)。"""
    first_form = {}
    counts = Counter()
    order = {}
    skipped_local = 0
    for match in _IP_TOKEN.finditer(text or ""):
        token = match["address"].rstrip(".")
        if "." in token and token.count(":") == 1:
            host, port = token.split(":")
            if port.isascii() and port.isdecimal():
                token = host
        if "." not in token and ":" not in token:
            continue
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            continue
        if exclude_local and any(addr in net for net in _LOCAL_NETWORKS):
            skipped_local += 1
            continue
        if addr not in first_form:
            first_form[addr] = token
            order[token] = len(order)
        canonical = first_form[addr]
        counts[canonical] += 1

    ips = sorted(counts.keys(), key=lambda ip: (-counts[ip], order[ip]))
    return ips, dict(counts), skipped_local


def _build_entry(ip, info, error, count):
    if error is not None or not isinstance(info, dict):
        return {
            "ip": ip,
            "count": count,
            "info": None,
            "error": error or "查询失败",
            "score": -1,
            "level": "error",
            "label": "查询失败",
            "headline": error or "查询失败",
            "reasons": [],
            "cc": "",
            "city": "",
            "asn": None,
            "org": "",
        }
    risk = compute_risk_score(info)
    return {
        "ip": ip,
        "count": count,
        "info": info,
        "error": None,
        "score": risk["score"],
        "level": risk["level"],
        "label": risk["label"],
        "headline": risk["headline"],
        "reasons": list(risk.get("reasons") or []),
        "cc": info.get("cc") or "",
        "city": info.get("city") or "",
        "asn": info.get("asn"),
        "org": info.get("org") or "",
    }


def sort_scan_entries(entries):
    """按风险等级（高风险→注意→纯净→失败）、风险分降序、出现频次降序排列。"""
    return sorted(
        entries,
        key=lambda item: (
            _LEVEL_ORDER.get(item["level"], 9),
            -item["score"],
            -item["count"],
            item["ip"],
        ),
    )


def summarize_scan(entries) -> dict:
    """统计扫描结果的风险分布、高频国家与高频 ASN。"""
    counts = Counter(item["level"] for item in entries)
    countries = Counter()
    asns = Counter()
    total_hits = 0
    for item in entries:
        total_hits += int(item.get("count") or 1)
        if item["level"] == "error":
            continue
        if item.get("cc"):
            countries[item["cc"]] += 1
        if item.get("asn"):
            org = (item.get("org") or "").strip()
            label = "AS%s" % item["asn"] + ((" " + org[:16]) if org else "")
            asns[label] += 1
    return {
        "total": len(entries),
        "risk": counts.get(STATUS_RISK, 0),
        "warn": counts.get(STATUS_WARN, 0),
        "clean": counts.get(STATUS_CLEAN, 0),
        "error": counts.get("error", 0),
        "total_hits": total_hits,
        "top_countries": countries.most_common(3),
        "top_asns": asns.most_common(3),
    }


def filter_scan_entries(entries, mode="all"):
    """按风险等级筛选扫描结果。"""
    if mode == "risk":
        return [item for item in entries if item["level"] == STATUS_RISK]
    if mode == "warn_risk":
        return [item for item in entries if item["level"] in (STATUS_RISK, STATUS_WARN)]
    if mode == "clean":
        return [item for item in entries if item["level"] == STATUS_CLEAN]
    return list(entries)


def _scan_ips(ips, api_key, counts, progress_cb, cancel_event, max_workers, tor_future):
    hit_counts = counts or {}
    total = len(ips)
    results = {}
    valid = []
    done = 0
    cancelled = False

    def report():
        if progress_cb is not None:
            try:
                progress_cb(done, total)
            except Exception:
                pass

    for ip in ips:
        if is_ip(ip):
            valid.append(ip)
        else:
            results[ip] = (ip, None, "不是合法 IP")
            done += 1
    if done:
        report()

    if api_key and valid:
        for start in range(0, len(valid), BULK_LIMIT):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            chunk = valid[start:start + BULK_LIMIT]
            try:
                rows = lookup_bulk(chunk, api_key)
                for ip, info, error in rows:
                    results[ip] = (ip, info, error)
            except ApiError as exc:
                for ip in chunk:
                    results[ip] = (ip, None, str(exc))
            done += len(chunk)
            report()
    elif valid:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            batch = {}
        else:
            try:
                batch = lookup_keyless_batch(valid)
            except ApiError:
                batch = {}
        for ip, info in batch.items():
            results[ip] = (ip, info, None)
        if batch:
            done += len(batch)
            report()
        valid = [ip for ip in valid if ip not in batch]
        workers = max(1, min(max_workers, len(valid)))
        pool = ThreadPoolExecutor(max_workers=workers)
        try:
            future_map = {}
            for ip in valid:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                future_map[pool.submit(lookup_ip, ip, None, use_cache=True, timeout=5)] = ip
            for future in as_completed(future_map):
                ip = future_map[future]
                try:
                    info = future.result()
                    results[ip] = (ip, info, None)
                except ApiError as exc:
                    results[ip] = (ip, None, str(exc))
                except Exception as exc:
                    results[ip] = (ip, None, "查询失败：%s" % exc)
                done += 1
                report()
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    for pending in future_map:
                        pending.cancel()
                    break
        finally:
            pool.shutdown(wait=False)

    if cancel_event is not None and cancel_event.is_set():
        cancelled = True
    try:
        exits = tor_future.result(timeout=4.1) if tor_future and not cancelled else frozenset()
    except TimeoutError:
        exits = frozenset()
    entries = []
    for ip in ips:
        if ip not in results:
            continue
        _, info, error = results[ip]
        if tor_match(ip, exits):
            info = mark_tor(info or {"ip": ip, "source": "public"})
            error = None
        entries.append(_build_entry(ip, info, error, int(hit_counts.get(ip, 1))))

    entries = sort_scan_entries(entries)
    return {
        "entries": entries,
        "summary": summarize_scan(entries),
        "cancelled": cancelled,
        "total_requested": total,
    }


def scan_ips_batch(queries, api_key=None, *, counts=None, progress_cb=None,
                   cancel_event=None, max_workers=4) -> dict:
    """查询最多 100 个 IP，并行刷新本地 Tor 库并合并结果。"""
    ips = list(dict.fromkeys(q.strip() for q in queries if q and q.strip()))
    if not ips:
        raise ApiError("没有可扫描的 IP", "NO_IPS")
    if len(ips) > SCAN_LIMIT:
        raise ApiError("单次最多扫描 %d 个唯一 IP（当前 %d 个）" % (SCAN_LIMIT, len(ips)), "TOO_MANY")
    if (cancel_event is not None and cancel_event.is_set()) or not any(map(is_ip, ips)):
        return _scan_ips(ips, api_key, counts, progress_cb, cancel_event, max_workers, None)
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(get_tor_exits)
    try:
        return _scan_ips(ips, api_key, counts, progress_cb, cancel_event, max_workers, future)
    finally:
        future.cancel()
        pool.shutdown(wait=False)
