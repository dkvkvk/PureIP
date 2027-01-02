"""Additional probes for the explicit Claude full check. No account or application secrets."""

import ipaddress
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from functools import partial

from . import env_check
from .claude_browser import BrowserSample, check_browser, public_ip
from .claude_check import Check, _attempt, _conclusion, _json
from .concurrency import parallel
from .status import STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from .threat_feeds import get_tor_exits


PROFILE_URL = "https://api.ipapi.is/"
COUNTRY_URL = "https://ipwho.is/%s?fields=success,ip,country_code"


@dataclass(frozen=True)
class Route:
    address: str = field(default="", repr=False)
    country: str = ""
    no_route: bool = False


@dataclass(frozen=True)
class NetworkSample:
    ipv4: Route = Route()
    ipv6: Route = Route()
    resolvers: tuple = ()
    profile: dict = field(default_factory=dict, repr=False)
    tor: frozenset = field(default_factory=frozenset, repr=False)
    browser: BrowserSample = BrowserSample()


def _locate(address, deadline):
    # Only public addresses observed by our own system probes qualify for lookup.
    # In particular DNS answers are untrusted and ICE addresses never go here.
    address = public_ip(address)
    if not address:
        return Route()
    country = ""
    data = _attempt(partial(_json, COUNTRY_URL % address, deadline)) or {}
    if data.get("success") is True and public_ip(data.get("ip")) == address:
        country = env_check._country_code(data.get("country_code")) or ""
    return Route(address, country)


def _system_route(family, deadline):
    address, unreachable = env_check._probe_egress(family, deadline)
    if unreachable:
        return Route(no_route=True)
    return _locate(address, deadline)


def _resolver_ips(deadline):
    # The "ip" and "ecs" TXT records refer to an end-user subnet, NOT a resolver.
    if sys.platform == "win32":
        command = (
            "$ErrorActionPreference='Stop'; "
            "Resolve-DnsName -Name whoami.ds.akahelp.net. -Type TXT -DnsOnly -NoHostsFile "
            "-QuickTimeout | ForEach-Object { if ($_.Strings.Count -eq 2 -and "
            "$_.Strings[0] -eq 'ns') { $_.Strings[1] } }"
        )
        try:
            response = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-NoLogo", "-Command", command],
                capture_output=True, text=True, encoding="ascii", errors="replace", check=True,
                timeout=min(2.5, env_check._remaining(deadline)),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            answers = [public_ip(line.strip()) for line in response.stdout.splitlines()]
            if any(answers):
                return tuple(dict.fromkeys(ip for ip in answers if ip))[:2]
        except (subprocess.SubprocessError, OSError):
            pass
    # Legacy A record is best-effort only. Keep using the OS resolver, never a
    # hard-coded public recursive resolver which would measure the wrong path.
    env_check._remaining(deadline)
    rows = socket.getaddrinfo("whoami.akamai.net.", None, socket.AF_INET, socket.SOCK_STREAM)
    answers = [public_ip(row[4][0]) for row in rows]
    return tuple(dict.fromkeys(ip for ip in answers if ip))[:2]


def _resolver_routes(deadline):
    return tuple(_locate(ip, deadline) for ip in _resolver_ips(deadline))


def run_network_checks(page, cancel):
    """Side by side with the basic check. Give the browser time to start, not longer HTTP timeouts."""
    if cancel.is_set():
        return NetworkSample()
    deadline = time.monotonic() + 5
    jobs = (partial(_system_route, socket.AF_INET, deadline),
            partial(_system_route, socket.AF_INET6, deadline),
            partial(_resolver_routes, deadline), partial(_json, PROFILE_URL, deadline),
            get_tor_exits, partial(check_browser, page, cancel))
    v4, v6, dns, profile, tor, browser = parallel([partial(_attempt, job) for job in jobs], 10.5)
    return NetworkSample(v4 or Route(), v6 or Route(), dns or (), profile or {},
                         tor or frozenset(), browser or BrowserSample("timeout"))


def _unknown(detail):
    return Check(STATUS_IDLE, "未确认 · " + detail, "incomplete")


def _version(address):
    return ipaddress.ip_address(address).version if address else None


def _reputation(report, sample):
    if not report.address:
        return _unknown("未获取 PureIP 出口")
    if report.address in sample.tor:
        return Check(STATUS_RISK, "命中 Tor 官方出口库", "tor")
    data = sample.profile
    if public_ip(data.get("ip")) != report.address:
        return _unknown("信誉源出口不同或不可用，未合并标签")
    if data.get("is_tor") is True:
        return Check(STATUS_RISK, "ipapi.is 标记为 Tor 节点", "tor")
    if data.get("is_abuser") is True:
        return Check(STATUS_WARN, "ipapi.is 标记为滥用来源", "abuse")
    tags = [text for flag, text in (("is_datacenter", "机房"), ("is_vpn", "VPN"),
                                    ("is_proxy", "代理"), ("is_mobile", "移动网络"))
            if data.get(flag) is True]
    prefix = "、".join(tags) + " · " if tags else ""
    if data.get("is_abuser") is not False or (not sample.tor and data.get("is_tor") is not False):
        return _unknown(prefix + "信誉数据不全")
    return Check(STATUS_CLEAN, prefix + "所查来源未命中 Tor 或滥用标记")


def _dns(report, resolvers):
    if not resolvers:
        return _unknown("未取得实际递归 DNS，配置仅供参考")
    countries = sorted({item.country for item in resolvers if item.country})
    if not countries or not report.country:
        return _unknown("已取得递归 DNS，地区信息不足")
    text = "递归 DNS " + " / ".join(countries) + " · 出口 " + report.country
    if any(cc != report.country for cc in countries):
        return Check(STATUS_WARN, text + "，跨区不一定泄漏", "resolver")
    if not all(item.country for item in resolvers):
        return _unknown(text + "，部分解析器地区未知")
    return Check(STATUS_CLEAN, text + "，本次地区一致")


def _route(report, route, other):
    if not route.address:
        if route.no_route:
            return Check(STATUS_IDLE, "系统报告无可用路由")
        return _unknown("未取得公网地址，可能超时")
    same_ip = report.address == route.address
    country = route.country or (report.country if same_ip else "")
    if country and report.country and country != report.country:
        if same_ip:
            return _unknown("同一地址的地区数据不一致")
        return Check(STATUS_RISK, "%s · 不同于 PureIP 出口 %s，疑似分流" %
                     (country, report.country), "split")
    if not report.country and country and other.country and country != other.country:
        return Check(STATUS_RISK, country + " · 与另一条线路地区不同", "split")
    if same_ip:
        return Check(STATUS_CLEAN, (country or "已连接") + " · 与 PureIP 出口相同")
    if _version(report.address) == _version(route.address):
        return Check(STATUS_WARN, (country or "已连接") + " · 与 PureIP 同协议出口 IP 不同", "route")
    if not country or not report.country:
        return _unknown("已连接，缺少地区信息")
    return Check(STATUS_CLEAN, country + " · 与 PureIP 出口同地区")


def _browser(report, sample):
    if not sample.browser.https:
        return _unknown("未收到浏览器 HTTPS 出口")
    observed, different, missing = [], False, False
    for address in sample.browser.https:
        family = _version(address)
        reference = report.address if _version(report.address) == family else (
            sample.ipv4.address if family == 4 else sample.ipv6.address)
        if not reference:
            missing = True
            outcome = "无对照"
        elif address != reference:
            different = True
            outcome = "不同"
        else:
            outcome = "一致"
        observed.append("IPv%d %s" % (family, outcome))
    detail = " · ".join(observed)
    if different:
        return Check(STATUS_WARN, detail + "，与本机同协议出口有差异", "browser_route")
    if missing:
        return _unknown(detail)
    return Check(STATUS_CLEAN, detail + "（同协议对比）")


def _webrtc(browser):
    references = {_version(ip): ip for ip in browser.https}
    missing = False
    for ip in browser.candidates:
        family = _version(ip)
        if family not in references:
            missing = True
        elif references[family] != ip:
            return Check(STATUS_RISK, "可见不同于浏览器 HTTPS 的公网 IPv%d" % family, "rtc_split")
    if browser.local:
        return Check(STATUS_WARN, "可见内网地址，不等于公网泄漏", "rtc_visible")
    if missing:
        return Check(STATUS_WARN, "可见公网地址，缺少同协议 HTTPS 对照", "rtc_visible")
    if browser.state != "complete":
        return _unknown({"timeout": "浏览器或 WebRTC 超时", "unsupported": "浏览器未开放 WebRTC",
                         "error": "浏览器检查未完成"}.get(browser.state, "无法启动浏览器自检"))
    if not browser.candidates:
        return _unknown("仅见临时主机名，未取得公网地址" if browser.masked else "未取得公网候选地址")
    return Check(STATUS_CLEAN, "可见公网地址与浏览器 HTTPS 一致")


def add_network_checks(report, sample):
    """Build a sanitized report. Keep the original timestamp and 60-second deadline."""
    checks = dict(report.checks)
    if sample.resolvers and checks["dns"].reason in ("dns_local", "dns_config"):
        label = "本地或虚拟解析器" if checks["dns"].reason == "dns_local" else "已读取配置"
        checks["dns"] = Check(STATUS_IDLE, label + " · 解析结果见 DNS 出口")
    checks.update(reputation=_reputation(report, sample), resolver=_dns(report, sample.resolvers),
                  ipv4=_route(report, sample.ipv4, sample.ipv6),
                  ipv6=_route(report, sample.ipv6, sample.ipv4),
                  browser=_browser(report, sample), webrtc=_webrtc(sample.browser))
    status, headline, advice = _conclusion(checks)
    return replace(report, checks=checks, status=status, headline=headline, advice=advice)
