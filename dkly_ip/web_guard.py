"""本地网页风险分析。只向固定地址下载情报库，目标网址不会发送给信誉服务。"""

import hashlib
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from collections import OrderedDict
from functools import partial
from threading import Lock
from typing import NamedTuple

from .api import _ssl_context
from .concurrency import parallel
from .reputation import cached_web_signals
from .status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from .threat_feeds import TextFeed, get_tor_exits


class Target(NamedTuple):
    scheme: str
    host: str
    port: int
    path: str
    query: str
    credentials: bool
    unicode_host: bool

    @property
    def key(self):
        default = 443 if self.scheme == "https" else 80
        authority = ("[" + self.host + "]") if ":" in self.host else self.host
        if self.port != default:
            authority += ":%d" % self.port
        return urllib.parse.urlunsplit((self.scheme, authority, self.path, self.query, ""))


BRANDS = {
    "paypal": ("paypal.com",), "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "google.co.uk", "google.com.hk", "google.com.tw", "google.co.jp"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "alipay": ("alipay.com", "alipay.hk"), "wechat": ("wechat.com", "weixin.qq.com"),
    "github": ("github.com", "github.io"), "binance": ("binance.com", "binance.us"),
    "steam": ("steampowered.com", "steamcommunity.com"),
}
SENSITIVE = re.compile(r"(?:^|[^a-z0-9])(?:login|log-in|signin|sign-in|auth|pay|bank|wallet|verify)(?:$|[^a-z0-9])")
ABUSE_TLDS = frozenset(("zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz"))
SHARED_HOSTS = ("google.com", "github.com", "microsoft.com", "sharepoint.com", "office.com",
                "cloudflare.com", "azure.com", "amazonaws.com", "googleusercontent.com", "dropbox.com",
                "forms.gle", "linktr.ee", "bit.ly", "tinyurl.com", "drive.google.com")
FAKE_NET = ipaddress.ip_network("198.18.0.0/15")
_CACHE_TTL = 600
_cache_lock = Lock()
_urls = OrderedDict()
_endpoints = OrderedDict()


def _ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _public(address):
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast and address not in FAKE_NET


def normalize_host(host):
    if not isinstance(host, str):
        return ""
    host = host.strip().rstrip(".")
    address = _ip(host)
    if address is not None:
        return str(address)
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return ""
    if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in host.split(".")):
        return ""
    return host


def parse_url(raw):
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if len(raw) > 8192 or "\\" in raw or any(ord(char) < 32 or ord(char) == 127 for char in raw):
        return None
    try:
        url = urllib.parse.urlsplit(raw)
        scheme = url.scheme.lower()
        if scheme not in ("http", "https") or not url.hostname:
            return None
        host = normalize_host(url.hostname)
        if not host or ("%" in host and _ip(host) is None):
            return None
        port = url.port if url.port is not None else (443 if scheme == "https" else 80)
        if port == 0 or "%" in host:
            return None
        return Target(scheme, host, port, url.path or "/", url.query, "@" in url.netloc,
                      any(ord(char) > 127 for char in url.hostname))
    except ValueError:
        return None


def ignored_host(host):
    address = _ip(host)
    if address is not None:
        return not _public(address)
    return "." not in host or host.endswith((".localhost", ".local", ".lan", ".internal", ".home.arpa"))


def _under(host, domain):
    return host == domain or host.endswith("." + domain)


def whitelist_domains(values):
    if not isinstance(values, (tuple, list, frozenset, set)):
        return frozenset()
    return frozenset(host for host in map(normalize_host, values) if host and not ignored_host(host))


def is_whitelisted(host, whitelist):
    host = normalize_host(host)
    return bool(host and any(_under(host, domain) for domain in whitelist_domains(whitelist)))


def _root_domain(host):
    labels = host.split(".")
    # Common country-code second-level suffixes, for heuristics only.
    count = 3 if len(labels[-1]) == 2 and len(labels) > 2 and labels[-2] in (
        "ac", "co", "com", "edu", "gov", "net", "org"
    ) else 2
    return ".".join(labels[-count:])


def parse_phishing_feed(lines):
    urls, hosts = set(), set()
    shared = (*SHARED_HOSTS, *(domain for domains in BRANDS.values() for domain in domains))
    for line in lines:
        target = parse_url(line)
        if target is None or ignored_host(target.host):
            continue
        urls.add(target.key)
        if not any(_under(target.host, domain) for domain in shared):
            hosts.add(target.host)
            root = _root_domain(target.host)
            if target.host == "www." + root:
                hosts.add(root)
    return frozenset(urls), frozenset(hosts)


_OPENPHISH = TextFeed("https://openphish.com/feed.txt", parse_phishing_feed,
                      (frozenset(), frozenset()), 7200, 5)


def _get_cached(cache, key):
    with _cache_lock:
        value = cache.get(key)
        if value and value[0] > time.monotonic():
            cache.move_to_end(key)
            return value[1]
        return None


def _put_cached(cache, key, value, ttl):
    with _cache_lock:
        cache[key] = time.monotonic() + ttl, value
        cache.move_to_end(key)
        if len(cache) > 256:
            cache.popitem(last=False)


def _url_signals(target):
    host = target.host
    findings = []
    if target.credentials:
        findings.append(("网址含 @ 凭据，可能伪装真实目标域名", 55))
    if target.unicode_host or any(part.startswith("xn--") for part in host.split(".")):
        findings.append(("国际化／Punycode 域名，需核对是否为同形字仿冒", 30))
    if _ip(host) is not None:
        findings.append(("直接访问裸公网 IP", 30))
    else:
        base = _root_domain(host)
        sub = host[:-len(base)].strip(".") if host != base else ""
        tokens = set(re.split(r"[^a-z0-9]+", sub))
        for brand, allowed in BRANDS.items():
            if brand in tokens and not any(_under(host, domain) for domain in allowed):
                findings.append(("非官方子域名使用 %s 品牌" % brand, 40))
                break
        if sub and (len(sub) >= 45 or sub.count(".") >= 3):
            findings.append(("子域名超长或层级过多", 20))
    text = urllib.parse.unquote(target.path).lower()
    sensitive = bool(SENSITIVE.search(text) or SENSITIVE.search(host))
    if host.split(".")[-1] in ABUSE_TLDS and sensitive:
        findings.append(("易滥用域名后缀与登录或验证关键词组合", 25))
    if target.scheme == "http" and SENSITIVE.search(text):
        findings.append(("HTTP 明文传输涉及登录、支付或验证的路径", 35))
    return findings


def _tls_error(exc):
    code = getattr(exc, "verify_code", 0)
    message = str(getattr(exc, "verify_message", "") or exc).lower()
    if code == 10 or "expired" in message:
        return "TLS 证书已过期"
    if code in (18, 19) or "self signed" in message or "self-signed" in message:
        return "TLS 证书为自签名证书"
    if code in (62, 64) or "mismatch" in message or "not valid for" in message:
        return "TLS 证书域名不匹配"
    if code == 9:
        return "TLS 证书尚未生效"
    return "TLS 证书信任链无法验证"


def _resolve(host, port):
    literal = _ip(host)
    if literal is not None:
        return (literal,) if _public(literal) else ()
    addresses = set()
    for row in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = _ip(row[4][0])
        if ip is not None and _public(ip):
            addresses.add(ip)
    return sorted(addresses, key=lambda ip: (ip.version, int(ip)))[:12]


def _inspect_endpoint(target, check_tls):
    timeout = 3.0
    deadline = time.monotonic() + timeout
    try:
        addresses = _resolve(target.host, target.port)
    except OSError:
        return (), "目标域名解析未完成", False
    if not addresses:
        return (), "暂无公网地址（已忽略内网和 Fake-IP）", False
    if not check_tls:
        return tuple(map(str, addresses)), "", False
    try:
        context = _ssl_context()
    except OSError:
        return tuple(map(str, addresses)), "TLS 校验环境不可用", False
    for address in addresses:
        try:
            family = socket.AF_INET if address.version == 4 else socket.AF_INET6
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                raw.settimeout(min(remaining, timeout))
                endpoint = (str(address), target.port)
                raw.connect(endpoint if address.version == 4 else (*endpoint, 0, 0))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                raw.settimeout(min(remaining, timeout))
                with context.wrap_socket(raw, server_hostname=target.host):
                    return tuple(map(str, addresses)), "TLS 证书与域名校验通过", False
        except ssl.SSLCertVerificationError as exc:
            return tuple(map(str, addresses)), _tls_error(exc), True
        except OSError:
            continue
    return tuple(map(str, addresses)), "TLS 握手未完成", False


def _result(target, findings=(), *, tls_detail="", ip_detail="", feed_hit=False, feed_available=False,
            skipped=False):
    score = 100 if feed_hit else min(100, sum(points for _, points in findings))
    level = STATUS_RISK if score >= 60 else STATUS_WARN if score >= 20 else STATUS_CLEAN
    label = {"clean": "暂无风险信号", "warn": "可疑网页", "risk": "高危网页"}[level]
    if skipped:
        label = "已跳过"
    return {"score": score, "level": level, "label": label, "headline": label,
            "reasons": ["%s (+%d)" % (reason, points) for reason, points in findings],
            "host": target.host if target else "", "scheme": target.scheme if target else "",
            "tls_detail": tls_detail, "ip_detail": ip_detail, "feed_hit": feed_hit,
            "feed_available": feed_available, "skipped": skipped}


def analyze_url(raw_url, *, check_tls=True, check_ip=True, use_cache=True) -> dict:
    target = parse_url(raw_url)
    if target is None:
        return _result(None, [("网址格式无效或协议不受支持", 25)], skipped=True)
    if ignored_host(target.host):
        return _result(target, ip_detail="内网或本机地址，已跳过", skipped=True)
    check_tls = bool(check_tls and target.scheme == "https")
    digest = hashlib.sha256(target.key.encode("utf-8", "surrogatepass")).digest()
    key = (digest, target.credentials, target.unicode_host, check_tls, bool(check_ip))
    cached = _get_cached(_urls, key) if use_cache else None
    if cached:
        return dict(cached, reasons=list(cached["reasons"]))
    findings = _url_signals(target)
    feed, exits = parallel([_OPENPHISH.get, get_tor_exits if check_ip else frozenset], 5.05)
    urls, hosts = feed or ((), ())
    available = bool(urls)
    listed = (target.key in urls or target.host in hosts
              or (target.host.startswith("www.") and target.host[4:] in hosts))
    if listed:
        findings.insert(0, ("命中 OpenPhish 钓鱼库", 100))
    tls_detail = "未检查 TLS" if target.scheme == "https" else "HTTP 明文连接"
    ip_detail = "未检查落地 IP"
    if (check_ip or check_tls) and not listed and not target.credentials and sum(p for _, p in findings) < 60:
        endpoint_key = target.host, target.port, check_tls
        endpoint = _get_cached(_endpoints, endpoint_key) if use_cache else None
        if endpoint is None:
            endpoint, = parallel([partial(_inspect_endpoint, target, check_tls)], 3)
            if endpoint is not None:
                _put_cached(_endpoints, endpoint_key, endpoint, _CACHE_TTL if endpoint[0] else 60)
        addresses, detail, cert_error = endpoint or ((), "解析或 TLS 握手超时", False)
        if check_tls:
            tls_detail = detail
        if cert_error:
            findings.append((detail, 65))
        if check_ip:
            flags = set()
            for ip in addresses:
                flags.update(cached_web_signals(ip))
                if ip in (exits or ()):
                    flags.add("tor")
            risks = {"tor": ("落地 IP 命中 Tor 出口", 50), "threat": ("命中恶意威胁记录", 60),
                     "attacker": ("命中攻击源记录", 60), "abuser": ("命中滥用记录", 30),
                     "dnsbl": ("命中 DNSBL 名单", 30)}
            findings.extend(risks[name] for name in risks if name in flags)
            ip_detail = " · ".join(addresses[:4]) if addresses else detail
            if flags:
                ip_detail += " · " + "、".join(risks[name][0] for name in risks if name in flags)
            elif addresses:
                ip_detail += " · 本机信誉缓存暂无风险信号"
    result = _result(target, findings, tls_detail=tls_detail, ip_detail=ip_detail,
                     feed_hit=listed, feed_available=available)
    _put_cached(_urls, key, dict(result, reasons=list(result["reasons"])), _CACHE_TTL if available else 60)
    return result
