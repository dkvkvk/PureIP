"""本机环境一致性体检、0–100 综合风险评分与 AI/常用服务连通性测速。"""

import errno
import html
import http.client
import ipaddress
import json
import locale
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime
from functools import lru_cache, partial
from typing import Optional, Tuple

from .api import ApiError, UA, _ssl_context, lookup_ip
from .formatting import format_tz_offset
from .status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN


PROBE_SERVICES = (
    ("Claude", "https://claude.ai"),
    ("ChatGPT", "https://chatgpt.com"),
    ("Gemini", "https://gemini.google.com"),
    ("Google", "https://www.google.com/generate_204"),
    ("GitHub", "https://github.com"),
)

DIAGNOSTICS_TIMEOUT = 6
NETWORK_ERRORS = (OSError, http.client.HTTPException)
NATIVE_UNKNOWN = (None, "无法判定（RDAP 未返回注册国家）")
DUAL_STACK_UNKNOWN = (None, "双栈检测未完成")
DNS_UNKNOWN = (None, "无法读取系统 DNS 配置")
ECHO_HOSTS = {socket.AF_INET: "api.ipify.org", socket.AF_INET6: "api6.ipify.org"}
NO_ROUTE_ERRORS = {
    errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENETUNREACH, errno.EADDRNOTAVAIL,
    10047, 10043, 10051, 10049,  # Winsock equivalents
}
CN_PUBLIC_DNS = frozenset((
    "223.5.5.5", "223.6.6.6", "114.114.114.114", "114.114.115.115",
    "119.29.29.29", "2400:3200::1", "2400:3200:baba::1",
))
VIRTUAL_DNS = ipaddress.ip_network("198.18.0.0/15")


def _country_code(value):
    if isinstance(value, str):
        value = value.strip().upper()
        if len(value) == 2 and value.isascii() and value.isalpha() and value not in ("XX", "ZZ"):
            return value
    return None


def _parallel(jobs, timeout):
    """按提交顺序收集已完成的任务，超过总时限时返回已取得的结果。"""
    if not jobs:
        return []
    pool = ThreadPoolExecutor(max_workers=min(6, len(jobs)))
    futures = []
    deadline = time.monotonic() + timeout
    try:
        futures = [pool.submit(job) for job in jobs]
        done, _ = wait(futures, timeout=max(0, deadline - time.monotonic()))
        return [future.result() if future in done else None for future in futures]
    finally:
        for future in futures:
            future.cancel()
        pool.shutdown(wait=False)


def _remaining(deadline):
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise socket.timeout()
    return timeout


@lru_cache(maxsize=128)
def _rdap_network(ip, timeout):
    request = urllib.request.Request(
        "https://rdap.org/ip/" + ip,
        headers={"User-Agent": UA, "Accept": "application/rdap+json"},
    )
    with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context()) as response:
        network = json.loads(response.read(256 * 1024))
    if not isinstance(network, dict):
        return None, None
    name = network.get("name")
    return _country_code(network.get("country")), name if isinstance(name, str) else None


def check_native_ip(ip_info, timeout=5) -> Tuple[Optional[str], str]:
    """用 RDAP 网段注册国家和地理库国家做启发式比对。"""
    if not isinstance(ip_info, dict) or ip_info.get("bogon"):
        return NATIVE_UNKNOWN
    try:
        address = ipaddress.ip_address(ip_info.get("ip") or "")
        if not address.is_global or address.is_multicast:
            return NATIVE_UNKNOWN
        registered, name = _rdap_network(str(address), min(timeout, DIAGNOSTICS_TIMEOUT))
    except urllib.error.HTTPError as exc:
        exc.close()
        return NATIVE_UNKNOWN
    except NETWORK_ERRORS + (ValueError, TypeError):
        return NATIVE_UNKNOWN

    if not registered:
        return NATIVE_UNKNOWN
    suffix = " · RDAP 网段 %s" % " ".join(name.split())[:48] if name else ""
    located = _country_code(ip_info.get("cc"))
    if not located:
        return None, "无法判定（出口归属地未知，注册地 %s）%s" % (registered, suffix)
    if registered == located:
        return STATUS_CLEAN, "原生 IP（注册地 %s 与归属地一致）%s" % (registered, suffix)
    return STATUS_WARN, "疑似广播 IP（注册地 %s ≠ 归属地 %s）%s" % (registered, located, suffix)


class _NoRoute(OSError):
    """操作系统明确报告该地址族不可用或没有路由。"""


def _echo_ip(family, deadline):
    # 直连并固定地址族，避免 HTTP 代理替两个探测代发请求。
    host = ECHO_HOSTS[family]
    addresses = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
    context = _ssl_context()
    failure = None
    for af, socktype, proto, _, address in addresses:
        try:
            with socket.socket(af, socktype, proto) as raw:
                raw.settimeout(_remaining(deadline))
                raw.connect(address)
                raw.settimeout(_remaining(deadline))
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    tls.settimeout(_remaining(deadline))
                    conn = http.client.HTTPSConnection(host, context=context)
                    conn.sock = tls
                    try:
                        conn.request("GET", "/", headers={"User-Agent": UA, "Accept": "text/plain"})
                        tls.settimeout(_remaining(deadline))
                        with conn.getresponse() as response:
                            if response.status != 200:
                                raise ValueError("IP echo HTTP %d" % response.status)
                            tls.settimeout(_remaining(deadline))
                            ip = ipaddress.ip_address(response.read(64).decode("ascii").strip())
                    finally:
                        conn.close()
        except OSError as exc:
            if exc.errno not in NO_ROUTE_ERRORS or failure is None:
                failure = exc
            continue
        version = 4 if family == socket.AF_INET else 6
        if ip.version != version or not ip.is_global or ip.is_multicast:
            raise ValueError("Unexpected IP echo")
        return str(ip)
    if failure is None:
        raise OSError("No addresses for IP echo")
    if failure.errno in NO_ROUTE_ERRORS:
        raise _NoRoute() from failure
    raise failure


def _probe_egress(family, deadline):
    try:
        return _echo_ip(family, deadline), False
    except _NoRoute:
        return None, True
    except NETWORK_ERRORS + (ValueError,):
        return None, False


def _lookup_country(ip, api_key, deadline):
    try:
        info = lookup_ip(ip, api_key, timeout=_remaining(deadline))
        if ipaddress.ip_address(info.get("ip")) != ipaddress.ip_address(ip):
            return None
        return _country_code(info.get("cc"))
    except (ApiError, AttributeError, TypeError, ValueError) + NETWORK_ERRORS:
        return None


def check_dual_stack(api_key=None, timeout=5) -> Tuple[Optional[str], str]:
    """分别探测系统 IPv4 和 IPv6 路由及公网出口国家。"""
    timeout = min(timeout, DIAGNOSTICS_TIMEOUT)
    deadline = time.monotonic() + timeout
    v4, v6 = _parallel([partial(_probe_egress, family, deadline) for family in ECHO_HOSTS], timeout)
    if v4 is None or v6 is None:
        return DUAL_STACK_UNKNOWN
    ip4, no_v4 = v4
    ip6, no_v6 = v6
    if ip4 and no_v6:
        return STATUS_CLEAN, "仅 IPv4 出口（无 IPv6 泄漏风险）"
    if ip6 and no_v4:
        return STATUS_CLEAN, "仅 IPv6 出口（未发现 IPv4 出口）"
    remaining = deadline - time.monotonic()
    if not ip4 or not ip6 or remaining <= 0:
        return DUAL_STACK_UNKNOWN

    cc4, cc6 = _parallel([partial(_lookup_country, ip, api_key, deadline) for ip in (ip4, ip6)], remaining)
    if not cc4 or not cc6:
        return DUAL_STACK_UNKNOWN
    if cc4 == cc6:
        return STATUS_CLEAN, "双栈一致（v4 %s / v6 %s）" % (cc4, cc6)
    return STATUS_RISK, "检测到双栈分流泄漏（v4 %s ≠ v6 %s）" % (cc4, cc6)


def _configured_dns_servers(timeout):
    if sys.platform == "win32":
        command = (
            "$ErrorActionPreference = 'Stop'; "
            "$interfaces = @(Get-NetIPInterface -ConnectionState Connected); "
            "Get-DnsClientServerAddress | Where-Object { "
            "$_.InterfaceIndex -in $interfaces.InterfaceIndex "
            "} | Select-Object -ExpandProperty ServerAddresses"
        )
        result = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, encoding="ascii", errors="replace", check=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return result.stdout.splitlines()
    with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as config:
        entries = (line.split("#", 1)[0].split() for line in config)
        return [parts[1] for parts in entries if len(parts) >= 2 and parts[0] == "nameserver"]


def check_dns_leak(egress_cc, timeout=5) -> Tuple[Optional[str], str]:
    """评估系统已配置解析器，地址仅作为线索，无法验证实际递归出口。"""
    try:
        entries = _configured_dns_servers(min(timeout, DIAGNOSTICS_TIMEOUT))
    except (OSError, subprocess.SubprocessError):
        return DNS_UNKNOWN
    servers = {}
    for entry in entries:
        try:
            address = ipaddress.ip_address(entry.strip().split("%", 1)[0])
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_unspecified and not address.is_multicast:
            servers[str(address)] = address
    if not servers:
        return None, "系统未提供可识别的 DNS 服务器地址"

    cc = _country_code(egress_cc)
    cn_dns = [ip for ip in servers if ip in CN_PUBLIC_DNS]
    if cn_dns:
        listed = "、".join(cn_dns)
        if cc and cc != "CN":
            return STATUS_RISK, "出口 %s，系统配置含中国大陆公共 DNS %s（可能泄漏）" % (cc, listed)
        if cc == "CN" and len(cn_dns) == len(servers):
            return STATUS_CLEAN, "系统配置含中国大陆公共 DNS %s，与出口地区一致" % listed
        if cc == "CN":
            return None, "系统同时配置中国大陆公共 DNS %s 和其他解析器，实际出口未知" % listed
        return STATUS_WARN, "系统配置含中国大陆公共 DNS %s，出口地区未知" % listed

    listed = "、".join(list(servers)[:3])
    if len(servers) > 3:
        listed += " 等"
    if all(ip.is_loopback or ip.is_private or ip in VIRTUAL_DNS for ip in servers.values()):
        return STATUS_WARN, "系统配置为本地／私网或虚拟 DNS %s，上游出口未知" % listed
    return None, "系统配置 DNS %s，实际解析出口未知" % listed


def local_tz_offset_seconds() -> int:
    """返回当前系统本地时区相对 UTC 的秒数偏移。"""
    offset = datetime.now().astimezone().utcoffset()
    return int(offset.total_seconds()) if offset is not None else 0


def local_locale_code() -> str:
    """返回当前系统语言区域代码（如 zh-CN / en-US）。"""
    try:
        lang, _ = locale.getdefaultlocale()
        if lang:
            return lang.replace("_", "-")
    except Exception:
        pass
    return "unknown"


def check_environment(ip_info, *, local_offset=None, sys_locale=None) -> dict:
    """比对系统时区与出口 IP 时区，并检查系统语言区域暴露风险。"""
    if local_offset is None:
        local_offset = local_tz_offset_seconds()
    if sys_locale is None:
        sys_locale = local_locale_code()

    local_tz_str = format_tz_offset(local_offset)
    ip_offset = ip_info.get("tz_offset") if isinstance(ip_info, dict) else None
    ip_cc = _country_code(ip_info.get("cc")) if isinstance(ip_info, dict) else None
    try:
        ip_offset = int(ip_offset) if ip_offset is not None else None
    except (TypeError, ValueError, OverflowError):
        ip_offset = None

    if ip_offset is None:
        tz_match = None
        tz_detail = "本机 %s · 出口时区未知（填免费 key 可比对）" % local_tz_str
    elif ip_offset == int(local_offset):
        tz_match = True
        tz_detail = "一致（%s）" % local_tz_str
    else:
        tz_match = False
        tz_detail = "不一致：本机 %s ≠ 出口 %s" % (local_tz_str, format_tz_offset(ip_offset))

    loc_lower = (sys_locale or "").lower()
    is_zh = loc_lower.startswith("zh") or "chinese" in loc_lower
    locale_warn = bool(is_zh and ip_cc and ip_cc not in ("CN", "HK", "MO", "TW"))
    if locale_warn:
        locale_detail = "%s（与非中文地区出口不一致，地区敏感服务可能留意）" % sys_locale
    else:
        locale_detail = sys_locale

    return {
        "local_tz_offset": int(local_offset),
        "ip_tz_offset": ip_offset,
        "tz_match": tz_match,
        "tz_detail": tz_detail,
        "locale": sys_locale,
        "is_zh_locale": is_zh,
        "locale_warn": locale_warn,
        "locale_detail": locale_detail,
        "dual_stack_status": None,
        "dual_stack_detail": "等待双栈检测…",
        "dns_leak_status": None,
        "dns_leak_detail": "等待 DNS 检测…",
        "native_status": None,
        "native_detail": "等待 RDAP 判定…",
    }


def compute_risk_score(ip_info, env=None) -> dict:
    """计算 0–100 综合风险分（越低越纯净），返回分数、等级、中文说明与扣分明细。"""
    if not isinstance(ip_info, dict):
        return {"score": 100, "level": STATUS_RISK, "label": "检测异常", "reasons": ["未获取到 IP 数据"]}
    if ip_info.get("bogon"):
        return {"score": 50, "level": STATUS_WARN, "label": "保留地址", "reasons": ["私有或保留网段 (+50)"]}

    score = 0
    reasons = []
    sec = ip_info.get("sec") or {}
    if ip_info.get("conn_type") == "hosting" or sec.get("hosting"):
        score += 20
        reasons.append("机房托管线路 (+20)")
    if sec.get("relay"):
        score += 15
        reasons.append("网络中继节点 (+15)")
    if sec.get("vpn"):
        score += 30
        reasons.append("命中 VPN 特征 (+30)")
    if sec.get("proxy"):
        score += 35
        reasons.append("命中代理特征 (+35)")
    if sec.get("tor"):
        score += 50
        reasons.append("命中 Tor 出口 (+50)")
    if sec.get("abuser"):
        score += 30
        reasons.append("存在滥用记录 (+30)")
    if sec.get("threat") or sec.get("attacker"):
        score += 40
        reasons.append("命中威胁/攻击源 (+40)")

    if isinstance(env, dict):
        if env.get("tz_match") is False:
            score += 10
            reasons.append("系统与出口时区不一致 (+10)")
        if env.get("locale_warn"):
            score += 5
            reasons.append("系统语言区域与出口不一致 (+5)")
        if env.get("dual_stack_status") == STATUS_RISK:
            score += 20
            reasons.append("IPv4/IPv6 出口分流泄漏 (+20)")
        if env.get("dns_leak_status") == STATUS_RISK:
            score += 15
            reasons.append("系统 DNS 配置提示潜在泄漏 (+15)")
        if env.get("native_status") == STATUS_WARN:
            score += 10
            reasons.append("疑似广播/非原生 IP (+10)")

    score = max(0, min(100, score))
    leak_risk = isinstance(env, dict) and STATUS_RISK in (
        env.get("dual_stack_status"), env.get("dns_leak_status")
    )
    if leak_risk and score <= 35:
        level, label = STATUS_WARN, "轻微风险"
    elif score <= 15:
        level, label = STATUS_CLEAN, "极度纯净"
    elif score <= 35:
        level = STATUS_WARN if (sec.get("hosting") or sec.get("relay")) else STATUS_CLEAN
        label = "较纯净" if level == STATUS_CLEAN else "机房注意"
    elif score <= 55:
        level, label = STATUS_WARN, "轻微风险"
    else:
        level, label = STATUS_RISK, "高风险"
    return {"score": score, "level": level, "label": label, "reasons": reasons}


REGION_PAGES = frozenset((
    "unsupported-country", "unsupported-region", "unsupported-country-region",
    "region-unavailable", "not-available-in-your-country", "app-unavailable-in-region",
))
REGION_MESSAGE = re.compile(
    r"\b(?:not (?:currently )?(?:available|supported)|(?:currently )?unavailable)"
    r" in (?:your|this) (?:country|region|location)\b|\bunsupported country or region\b"
)


def _probe_result(name, url, status, summary, code=None, ms=None):
    if ms is not None:
        summary += " · %dms" % ms
    return {"name": name, "url": url, "status": status, "code": code, "ms": ms, "summary": summary}


def _probe_response(url, response, start):
    code = getattr(response, "status", None) or getattr(response, "code", None) or 200
    headers = getattr(response, "headers", None) or {}
    final_url = getattr(response, "geturl", lambda: url)() or url
    ms = int((time.monotonic() - start) * 1000)
    if code == 451:
        return STATUS_RISK, "地区不支持 (451)", code, ms
    if headers.get("CF-Mitigated", "").lower() == "challenge":
        return STATUS_WARN, "人机盾/风控 (%d)" % code, code, ms

    try:
        body = response.read(4096).decode("utf-8", "replace").lower() if code != 204 else ""
    except NETWORK_ERRORS:
        if code < 400:
            raise
        body = ""
    visible = re.sub(r"<(?:script|style)\b[^>]*>.*?(?:</(?:script|style)\s*>|$)", " ", body, flags=re.S)
    visible = " ".join(html.unescape(re.sub(r"<[^>]*>", " ", visible)).split())
    if ("just a moment" in visible and "/cdn-cgi/challenge-platform/" in body
            or "verify you are human" in visible):
        return STATUS_WARN, "人机盾/风控 (%d)" % code, code, ms

    target = urllib.parse.urlsplit(url)
    final = urllib.parse.urlsplit(final_url)
    target_host = re.sub(r"^www\.", "", target.hostname or "")
    final_host = re.sub(r"^www\.", "", final.hostname or "")
    login_hosts = {"gemini.google.com": "accounts.google.com", "chatgpt.com": "auth.openai.com"}
    same_service = (final.scheme == "https" and
                    final_host in (target_host, login_hosts.get(target_host)))
    path_parts = urllib.parse.unquote(final.path).lower().replace("_", "-").split("/")
    if same_service and any(part in REGION_PAGES for part in path_parts):
        return STATUS_RISK, "地区不支持", code, ms
    json_region_error = (
        body.lstrip().startswith("{")
        and re.search(r'"code"\s*:\s*"unsupported_country(?:_region(?:_territory)?)?"', body)
    )
    if same_service and (REGION_MESSAGE.search(visible) or json_region_error):
        return STATUS_RISK, "地区不支持", code, ms
    if code == 403:
        return STATUS_WARN, "人机盾/风控 (403)", code, ms
    if 200 <= code < 300 and same_service:
        if target.path == "/generate_204" and code != 204:
            return STATUS_WARN, "连通性响应异常 (%d)" % code, code, ms
        return STATUS_CLEAN, "可用", code, ms
    if 200 <= code < 400 and not same_service:
        return STATUS_WARN, "跳转至其他站点 (%d)" % code, code, ms
    status = STATUS_RISK if code >= 500 else STATUS_WARN
    return status, "HTTP %d" % code, code, ms


def probe_service(name, url, timeout=6) -> dict:
    """使用轻量 GET 判断服务入口可达性、访问限制和响应延迟。"""
    start = time.monotonic()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"}, method="GET")
        try:
            response = urllib.request.urlopen(request, timeout=min(timeout, DIAGNOSTICS_TIMEOUT),
                                              context=_ssl_context())
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            status, summary, code, ms = _probe_response(url, response, start)
    except NETWORK_ERRORS + (ValueError,) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        summary = "连接超时" if isinstance(reason, (TimeoutError, socket.timeout)) else "无法连接"
        return _probe_result(name, url, STATUS_RISK, summary)
    return _probe_result(name, url, status, summary, code, ms)


def probe_all_services(services=PROBE_SERVICES, timeout=6) -> list:
    """并发检测预设服务，在总时限内按原顺序返回结果。"""
    services = tuple(services)
    timeout = min(timeout, DIAGNOSTICS_TIMEOUT)
    jobs = [partial(probe_service, name, url, timeout) for name, url in services]
    results = _parallel(jobs, timeout)
    return [
        result if result is not None else _probe_result(name, url, STATUS_RISK, "连接超时")
        for (name, url), result in zip(services, results)
    ]


def run_full_diagnostics(ip_info, api_key=None) -> dict:
    """并发执行深度检测并汇总本机环境、风险分和服务结果。"""
    env = check_environment(ip_info)
    cc = ip_info.get("cc") if isinstance(ip_info, dict) else None
    native, dual_stack, dns_leak, probes = _parallel([
        partial(check_native_ip, ip_info),
        partial(check_dual_stack, api_key),
        partial(check_dns_leak, cc),
        partial(probe_all_services, timeout=5),
    ], DIAGNOSTICS_TIMEOUT)
    for field, result, fallback in (
        ("native", native, NATIVE_UNKNOWN),
        ("dual_stack", dual_stack, DUAL_STACK_UNKNOWN),
        ("dns_leak", dns_leak, DNS_UNKNOWN),
    ):
        env[field + "_status"], env[field + "_detail"] = result or fallback
    if probes is None:
        probes = [_probe_result(name, url, STATUS_RISK, "连接超时") for name, url in PROBE_SERVICES]
    return {"env": env, "risk": compute_risk_score(ip_info, env), "probes": probes}
