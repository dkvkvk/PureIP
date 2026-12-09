"""IP 线路画像、公开信誉源及 DNSBL 查询，供桌面入口在后台调用。"""

import http.client
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from functools import partial
from threading import Lock

from .api import ApiError, UA, _ssl_context, lookup_ip
from .concurrency import parallel
from .threat_feeds import TOR_SOURCE, get_tor_exits, tor_match


CLOUD_ASNS = {
    16509: "Amazon AWS", 14618: "Amazon AWS", 15169: "Google", 396982: "Google Cloud",
    8075: "Microsoft Azure", 13335: "Cloudflare", 14061: "DigitalOcean",
    20473: "Vultr / Choopa", 63949: "Akamai / Linode", 24940: "Hetzner", 16276: "OVH",
    45102: "Alibaba Cloud", 132203: "Tencent Cloud", 31898: "Oracle Cloud",
    9009: "M247", 212238: "Datacamp", 60068: "Datacamp", 36352: "ColoCrossing",
    53667: "FranTech", 60781: "Leaseweb", 7203: "Sharktech", 51167: "Contabo",
}
ORG_WORDS = re.compile(
    r"\b(?:amazon|aws|google cloud|microsoft|azure|digitalocean|vultr|linode|hetzner|ovh|"
    r"alibaba|tencent|oracle cloud|cloudflare|data[ -]?cent(?:er|re)|hosting|cloud|"
    r"servers?|vps|colo|cdn|proxy|vpn|leaseweb|choopa|m247|colocrossing|frantech|"
    r"datacamp|sharktech|contabo)\b", re.I
)
ISP_ORG_WORDS = re.compile(
    r"\b(?:comcast|xfinity|optimum|altice|charter|spectrum|verizon|at&t|att|cox|"
    r"frontier|centurylink|lumen|t-mobile|ntt|kddi|softbank|docomo|chinanet|"
    r"china telecom|china unicom|china mobile|cmcc|british telecom|virgin media|"
    r"deutsche telekom|vodafone|telefonica|rogers|bell canada|telstra|singtel|"
    r"cable|broadband|telecom|telecommunications|communications|ftth|residential)\b", re.I
)
VPN_ORG_WORDS = re.compile(
    r"\b(?:mullvad|nordvpn|expressvpn|protonvpn|surfshark|private internet access|"
    r"cyberghost|windscribe|ivpn|airvpn|hide\.me|torguard)\b", re.I
)
TOR_WORDS = re.compile(r"(?:^|[.\s_-])(?:tor[-_]?exit|for-privacy|torservers|torproject)(?=[.\s_-]|$)", re.I)
HOSTING_PTR = re.compile(
    r"(?:^|[.-])(?:ec2|compute|vps|cloud|hosted|servers?|dedi|cdn)(?=[.0-9-]|$)"
    r"|(?:^|\.)(?:amazonaws\.com|googleusercontent\.com)$"
)
HOME_PTR = re.compile(
    r"(?:^|[.-])(?:dsl|cable|fiber|ftth|broadband|home|res|dynamic|pppoe|mobile|lte|5g|pool)"
    r"(?=[.0-9-]|$)"
)
LINE_LABELS = {
    "residential": "家宽住宅", "mobile": "移动网络", "business": "企业专线",
    "institution": "教育/政府", "datacenter": "云机房 IDC", "unknown": "未知线路",
}
LINE_TYPES = {
    "isp": "residential", "residential": "residential", "fixed-line": "residential",
    "mobile": "mobile", "cellular": "mobile", "wireless": "mobile",
    "business": "business", "commercial": "business", "enterprise": "business",
    "education": "institution", "government": "institution",
    "hosting": "datacenter", "datacenter": "datacenter", "data center": "datacenter",
    "cdn": "datacenter",
}
SIGNALS = {
    "hosting": "机房", "vpn": "VPN", "proxy": "代理", "relay": "中继", "tor": "Tor",
    "abuser": "滥用", "threat": "威胁", "attacker": "攻击源", "crawler": "爬虫",
}
SOURCES = ("dklyIPdatabase", "ipapi.is", "ip-api.com")
ABUSE_LEVELS = {"very low": 0, "low": 1, "elevated": 2, "high": 3, "very high": 4}

DNSBL_ZONES = (
    ("Spamhaus", "zen.spamhaus.org", frozenset("127.0.0.%d" % code for code in (2, 3, 4, 9, 10, 11, 30))),
    ("SpamCop", "bl.spamcop.net", frozenset(("127.0.0.2",))),
    ("Barracuda", "b.barracudacentral.org", frozenset(("127.0.0.2",))),
    ("s5h.net", "all.s5h.net", frozenset(("127.0.0.2",))),
    ("PSBL", "psbl.surriel.com", frozenset(("127.0.0.2",))),
)
DNSBL_ERRORS = {
    "127.255.255.252": "区域错误", "127.255.255.254": "递归解析器未授权",
    "127.255.255.255": "请求限流",
}
NOT_FOUND = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME), 11001, 11004}
SOURCE_TIMEOUT = 5
CACHE_TTL = 600
CACHE_SIZE = 256
_CACHE = OrderedDict()
_RATE_LIMITS = {}
_CACHE_LOCK = Lock()
_NETWORK_ERRORS = (OSError, http.client.HTTPException, ValueError)


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    return " ".join(value.split())[:253] if isinstance(value, str) else ""


def _public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return ip if ip.is_global and not ip.is_multicast else None


def parse_asn(value):
    match = re.match(r"^(?:AS\s*)?(\d{1,10})(?=\s|$)", str(value or "").strip(), re.I)
    return int(match[1]) if match else None


def _ptr(value):
    host = _text(value).strip(".").lower()
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", host):
        return ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return ""


def classify_ptr(hostname):
    host = _ptr(hostname)
    if not host:
        return "none"
    if HOSTING_PTR.search(host):
        return "datacenter"
    if HOME_PTR.search(host):
        return "residential"
    return "unknown"


def _provider(asn, *organizations):
    if asn in CLOUD_ASNS:
        return CLOUD_ASNS[asn]
    for name in organizations:
        if ORG_WORDS.search(name):
            return name
    return ""


def _source(asn=None, org="", line="", ptr="", flags=None, provider="", abuse=(), cc=""):
    asn = parse_asn(asn)
    line = LINE_TYPES.get(_text(line).lower(), "unknown")
    org, ptr = _text(org), _ptr(ptr)
    return {
        "asn": asn, "org": org, "line": line, "ptr": ptr, "flags": flags or {},
        "provider": _text(provider) or _provider(asn, org), "abuse": abuse, "cc": _text(cc),
    }


def _dkly_source(info):
    if not info.get("ip") or info.get("bogon") or info.get("source") == "public":
        return {}
    sec = _mapping(info.get("sec"))
    flags = {flag: sec.get(flag) for flag in SIGNALS}
    if info.get("tor_official"):
        flags["tor"] = info.get("tor_prior")
    return _source(info.get("asn"), info.get("org"), info.get("conn_type") or info.get("company_type"),
                   info.get("hostname") or info.get("reverse"), flags, cc=info.get("cc"))


def _ipapi_source(data):
    company, asn, datacenter = (_mapping(data.get(key)) for key in ("company", "asn", "datacenter"))
    org = _text(company.get("name") or data.get("company") or asn.get("org"))
    asn_id = asn.get("asn") or data.get("asn")
    if not org and isinstance(asn_id, str):
        org = _text(re.sub(r"^AS\d+\s*", "", asn_id, flags=re.I))
    hosting = data.get("is_datacenter")
    line = company.get("type") or asn.get("type")
    if "hosting" in (company.get("type"), asn.get("type")):
        hosting = True
    elif data.get("is_mobile") is True:
        line = "mobile"
    flags = {name: data.get("is_" + name) for name in ("vpn", "proxy", "tor", "abuser")}
    crawler = data.get("is_crawler")
    if isinstance(crawler, str):
        crawler = bool(crawler.strip()) and crawler.lower() not in ("false", "unknown")
    flags.update(hosting=hosting, crawler=crawler)
    provider = _text(datacenter.get("datacenter")) or _provider(parse_asn(asn_id), org, _text(asn.get("org")))
    return _source(asn_id, org, line, data.get("hostname") or data.get("reverse"), flags, provider,
                   (company.get("abuser_score"), asn.get("abuser_score")),
                   _mapping(data.get("location")).get("country_code"))


def _ip_api_source(data):
    asn = _text(data.get("as"))
    isp, org = _text(data.get("isp")), _text(data.get("org"))
    provider = _provider(parse_asn(asn), org, isp, re.sub(r"^AS\d+\s*", "", asn, flags=re.I))
    return _source(asn, org or isp, "mobile" if data.get("mobile") is True else "",
                   data.get("reverse"), {"hosting": data.get("hosting"), "proxy": data.get("proxy")},
                   provider, cc=data.get("countryCode"))


def _abuse_score(sources):
    best = None
    for source in sources:
        for raw in source["abuse"]:
            match = re.fullmatch(r"(?:(\d+(?:\.\d+)?%?)\s*\()?([a-z ]+)\)?", _text(raw), re.I)
            if match and match[2].lower() in ABUSE_LEVELS:
                label = match[2].lower()
                rank = ABUSE_LEVELS[label]
                if best is None or rank > best["rank"]:
                    best = {"label": label.title(), "value": match[1], "rank": rank}
    return best


def _dnsbl_summary(checked=0, hits=(), skipped=(), *, detail=None, answers=None):
    total = len(DNSBL_ZONES)
    if detail is None:
        if hits:
            detail = "命中 %d/%d：%s" % (len(hits), checked, "、".join(hits))
        elif checked:
            detail = "0/%d 命中（已查询名单未上榜）" % checked
        else:
            detail = "无可用 DNSBL 响应"
        if skipped:
            detail += " · %d/%d 跳过" % (len(skipped), total)
    return {"checked": checked, "total": total, "hits": list(hits), "skipped": list(skipped),
            "status": "listed" if hits else "clear" if checked else "skipped",
            "detail": detail, "answers": answers or {}}


def _dnsbl_lookup(name):
    try:
        return {item[4][0] for item in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)}
    except socket.gaierror as exc:
        if exc.errno in NOT_FOUND:
            return set()
        raise


def _check_dnsbl_zone(reverse, zone, accepted):
    try:
        answers = _dnsbl_lookup(reverse + "." + zone + ".")
        if not answers:
            # NXDOMAIN also occurs on resolvers that silently block the zone.
            controls = _dnsbl_lookup("2.0.0.127." + zone + ".")
            if controls and controls <= accepted:
                return "clear", []
            answers = controls
        if answers and answers <= accepted:
            return "hit", sorted(answers)
        for code, reason in DNSBL_ERRORS.items():
            if code in answers:
                return "skip", "跳过／%s (%s)" % (reason, code)
        return "skip", "名单不可用或返回未识别代码%s" % (
            " (%s)" % ", ".join(sorted(answers)) if answers else "")
    except OSError:
        return "skip", "解析失败"


def check_dnsbl(ip, timeout=3) -> dict:
    """按各 DNSBL 的正式响应码分类，限流、权限与不可用均跳过。"""
    address = _public_ip(ip)
    if address is None:
        return _dnsbl_summary(skipped=["非公网 IP"], detail="跳过：需要公网 IPv4 地址")
    if address.version != 4:
        return _dnsbl_summary(skipped=["IPv6"], detail="跳过：DNSBL 反查仅支持 IPv4")
    reverse = ".".join(reversed(str(address).split(".")))
    jobs = [partial(_check_dnsbl_zone, reverse, zone, codes) for _, zone, codes in DNSBL_ZONES]
    outcomes = parallel(jobs, min(timeout, SOURCE_TIMEOUT))
    hits, skipped, answers = [], [], {}
    checked = 0
    for (name, _, _), outcome in zip(DNSBL_ZONES, outcomes):
        state, detail = outcome or ("skip", "解析超时")
        if state == "skip":
            skipped.append("%s：%s" % (name, detail))
        else:
            checked += 1
            if state == "hit":
                hits.append(name)
                answers[name] = detail
    return _dnsbl_summary(checked, hits, skipped, answers=answers)


def build_reputation(info, external=None, *, reverse=None, dnsbl=None, tor_official=False) -> dict:
    """合并已取得的信号。缺失字段保持未知，每个数据源至多投一票。"""
    info = _mapping(info)
    records = dict(external or {})
    base = _dkly_source(info)
    base_name = info.get("source") if info.get("source") in ("ipwho.is", "ip-api.com") else SOURCES[0]
    if base:
        records[base_name] = base
    names = ("ipwho.is", *SOURCES[1:]) if base_name == "ipwho.is" else SOURCES
    sources = [records[name] for name in names if name in records]
    hosts = [record["ptr"] for record in sources if record["ptr"]]
    if _ptr(reverse):
        hosts.append(_ptr(reverse))
    ptr_host = next(iter(hosts), "")
    ptr_types = {classify_ptr(host) for host in hosts}
    ptr_type = classify_ptr(ptr_host)
    if "datacenter" in ptr_types:
        ptr_type = "datacenter"
        ptr_host = next(host for host in hosts if classify_ptr(host) == ptr_type)
    elif "residential" in ptr_types:
        ptr_type = "residential"
        ptr_host = next(host for host in hosts if classify_ptr(host) == ptr_type)

    signals = {}
    for flag in SIGNALS:
        votes = {}
        inferred = []
        for name, record in records.items():
            value = record["flags"].get(flag)
            if flag == "hosting" and (record["provider"] or record["line"] == "datacenter"
                                      or classify_ptr(record["ptr"]) == "datacenter"):
                if value is not True:
                    inferred.append(name)
                value = True
            elif flag == "vpn" and (VPN_ORG_WORDS.search(record["org"]) or VPN_ORG_WORDS.search(record["ptr"])):
                if value is not True:
                    inferred.append(name)
                value = True
            elif flag == "tor" and (TOR_WORDS.search(record["org"]) or TOR_WORDS.search(record["ptr"])):
                if value is not True:
                    inferred.append(name)
                value = True
            if isinstance(value, bool):
                votes[name] = value
        if flag == "tor" and (tor_official or info.get("tor_official")):
            votes[TOR_SOURCE] = True
        signals[flag] = {"hits": sum(votes.values()), "reported": len(votes),
                         "sources": [name for name, value in votes.items() if value],
                         "inferred": inferred}

    provider = next((source["provider"] for source in sources if source["provider"]), "")
    datacenter = bool(signals["hosting"]["hits"] or ptr_type == "datacenter")
    lines = {source["line"] for source in sources}
    if datacenter:
        line = "datacenter"
    else:
        line = next((kind for kind in ("mobile", "institution", "business", "residential") if kind in lines),
                    "residential" if ptr_type == "residential" else "unknown")
        if line == "unknown" and any(ISP_ORG_WORDS.search(s["org"]) for s in sources if s["org"]):
            line = "residential"
    return {
        "line_type": line, "line_label": LINE_LABELS[line], "provider": provider,
        "ptr": ptr_host, "ptr_type": ptr_type, "is_datacenter": datacenter, "signals": signals,
        "tor": bool(signals["tor"]["hits"]),
        "asn": next((source["asn"] for source in sources if source["asn"]), None),
        "cc": next((source["cc"] for source in sources if source["cc"]), None),
        "abuser_score": _abuse_score(sources), "dnsbl": dnsbl or _dnsbl_summary(detail="尚未查询 DNSBL"),
        "sources_ok": len(sources), "sources_total": len(SOURCES),
        "sources": [name for name in names if name in records],
    }


def _reverse_host(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def _get_source(ip, name, timeout, key):
    encoded = urllib.parse.quote(ip, safe=":")
    if name == "ipapi.is":
        url = "https://api.ipapi.is/?q=" + encoded
    else:
        url = ("http://ip-api.com/json/" + encoded
               + "?fields=status,query,countryCode,isp,org,as,reverse,mobile,proxy,hosting")
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    if name == "ipapi.is" and key:
        request.add_unredirected_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context()) as response:
            data = json.loads(response.read(128 * 1024))
    except urllib.error.HTTPError as exc:
        with exc:
            if exc.code == 429:
                headers = exc.headers or {}
                wait_s = headers.get("Retry-After") or headers.get("X-Ttl") or ""
                fallback = 86400 - time.time() % 86400 if name == "ipapi.is" and not key else 60
                with _CACHE_LOCK:
                    _RATE_LIMITS[(name, bool(key))] = time.monotonic() + (
                        min(int(wait_s), 86400) if len(wait_s) <= 5 and wait_s.isascii() and wait_s.isdecimal()
                        else fallback
                    )
        return None
    except _NETWORK_ERRORS:
        return None

    data = _mapping(data)
    if data.get("error") or _public_ip(data.get("ip") or data.get("query")) != _public_ip(ip):
        return None
    if name == "ipapi.is":
        return _ipapi_source(data)
    if data.get("status") != "success":
        return None
    return _ip_api_source(data)


def _external_source(ip, name, timeout, use_cache, key=None):
    cache_key = (ip, name, bool(key))
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(cache_key)
        if use_cache and cached and cached[0] > now:
            return cached[1]
        if _RATE_LIMITS.get((name, bool(key)), 0) > now:
            return None
    source = _get_source(ip, name, timeout, key)
    if source is not None:
        with _CACHE_LOCK:
            _CACHE[cache_key] = time.monotonic() + CACHE_TTL, source
            _CACHE.move_to_end(cache_key)
            if len(_CACHE) > CACHE_SIZE:
                _CACHE.popitem(last=False)
    return source


def lookup_reputation(info, *, use_cache=True, timeout=5) -> dict:
    """复用已返回的 dkly 结果，并行补齐公开数据、PTR 与实时 DNSBL。"""
    info = _mapping(info)
    address = _public_ip(info.get("ip"))
    if address is None or info.get("bogon"):
        return build_reputation(info, dnsbl=check_dnsbl(None))
    ip, timeout = str(address), min(timeout, SOURCE_TIMEOUT)
    key = os.environ.get("PUREIP_IPAPI_IS_KEY", "").strip() or None
    reverse_job = partial(_reverse_host, ip) if not _ptr(info.get("hostname") or info.get("reverse")) else str
    b, c, reverse, dnsbl, exits = parallel([
        partial(_external_source, ip, SOURCES[1], timeout, use_cache, key),
        partial(_external_source, ip, SOURCES[2], timeout, use_cache),
        reverse_job,
        partial(check_dnsbl, ip, timeout=min(timeout, 3)),
        get_tor_exits,
    ], timeout)
    report = build_reputation(info, {name: row for name, row in zip(SOURCES[1:], (b, c)) if row is not None},
                              reverse=reverse, dnsbl=dnsbl or _dnsbl_summary(detail="DNSBL 检测超时"),
                              tor_official=tor_match(ip, exits or ()))
    flags = frozenset(key for key in ("tor", "threat", "attacker", "abuser")
                      if report["signals"][key]["hits"])
    if report["dnsbl"]["hits"]:
        flags |= {"dnsbl"}
    with _CACHE_LOCK:
        key = (ip, "web-signals", False)
        _CACHE[key] = (time.monotonic() + CACHE_TTL, flags)
        _CACHE.move_to_end(key)
        if len(_CACHE) > CACHE_SIZE:
            _CACHE.popitem(last=False)
    return report


def cached_web_signals(ip):
    """只读取此前显式 IP 评估留下的风险信号。"""
    with _CACHE_LOCK:
        cached = _CACHE.get((ip, "web-signals", False))
        return cached[1] if cached and cached[0] > time.monotonic() else frozenset()


def lookup_assessment_ip(query, api_key, *, use_cache=False):
    """主源不可用时保留显式查询的目标，或用公网回显确定本机目标。"""
    try:
        return dict(lookup_ip(query, api_key, use_cache=use_cache, timeout=SOURCE_TIMEOUT))
    except (ApiError, AttributeError, TypeError, ValueError) as error:
        try:
            if query:
                address = ipaddress.ip_address(query)
            else:
                request = urllib.request.Request("https://api64.ipify.org?format=json",
                                                 headers={"User-Agent": UA, "Accept": "application/json"})
                with urllib.request.urlopen(request, timeout=SOURCE_TIMEOUT, context=_ssl_context()) as response:
                    address = _public_ip(_mapping(json.loads(response.read(256))).get("ip"))
                if address is None:
                    raise ValueError("Missing public IP")
        except _NETWORK_ERRORS:
            if isinstance(error, ApiError):
                raise error
            raise ApiError("主源未返回有效 IP 数据", "BAD_RESPONSE") from error
        return {"ip": str(address), "type": "IPv%d" % address.version, "source": "public",
                "bogon": _public_ip(str(address)) is None}
