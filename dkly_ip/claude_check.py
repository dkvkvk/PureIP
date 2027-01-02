"""Claude 访问前检查。只探测固定 HTTPS 入口，不读取 Claude 凭据。"""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from functools import partial
from typing import Dict, NamedTuple

from . import env_check
from .concurrency import parallel
from .formatting import format_tz_offset
from .net import USER_AGENT, get_ssl_context, read_bounded
from .status import STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN


WEB_URL = "https://claude.ai/login"
CONSOLE_URL = "https://platform.claude.com/login"
STATUS_URL = "https://status.claude.com/api/v2/components.json"
EGRESS_URL = "https://ipwho.is/?fields=success,ip,country_code,timezone.offset"
ENDPOINTS = {"web": WEB_URL, "api": env_check.CLAUDE_MESSAGES_URL, "console": CONSOLE_URL}
LABELS = {
    "web": "网页登录", "api": "Claude API", "console": "登录授权", "official": "官方状态",
    "exit": "公网出口", "dns": "系统 DNS", "timezone": "时区对照", "code": "Code 环境",
}
NETWORK_LABELS = {
    "reputation": "出口信誉", "resolver": "DNS 出口", "ipv4": "IPv4 线路",
    "ipv6": "IPv6 线路", "browser": "浏览器出口", "webrtc": "WebRTC",
}
ALL_LABELS = {**LABELS, **NETWORK_LABELS}
SCOPE = "只查网络，无法判断账号状态。"
ROUTING_NOTE = "浏览器、Claude Code 和 PureIP 可能使用不同线路。"
VALID_SECONDS = 60
ERRORS = (OSError, http.client.HTTPException, ValueError, RecursionError, subprocess.SubprocessError)

# https://www.anthropic.com/legal/supported-regions (2026-11-12)
# 仅作正向参考。属地、地区例外和实际使用资格不能从出口国家代码推断。
REGION_CODES = frozenset("""
AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI
CV KH CM CA CF TD CL CO KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE
SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IQ IE IL IT
JM JP JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU
MX FM MD MC MN ME MA MZ NA NR NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE
PH PL PT QA RO RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SO SB ZA KR SS ES
LK SD SR SE CH TW TJ TZ TH TL TG TO TT TN TR TM TV UG AE GB US UY UZ VU VA VN ZM ZW
""".split())


class Check(NamedTuple):
    status: str
    detail: str
    reason: str = ""


_EXPLANATIONS = {
    "web": "检查 Claude 登录页的证书和页面响应。通过后仍需在官方页面自行登录。",
    "api": "匿名检查接口是否有响应。预期的 401 或 405 说明已连到接口，无法验证密钥、额度或模型权限。",
    "console": "只访问控制台登录入口，不提交账号。登录授权需要你在官方页面完成。",
    "official": "对照官方状态页的网页、接口、控制台和 Code 状态。官方故障时可稍后再试。",
    "exit": "这里显示 PureIP 本次连网所用的公网地址地区。换网或出口变化后，请稳定连接再测一次。",
    "dns": "这是电脑配置的 DNS。路由器和本地解析器可能继续转发请求。点「一键全检」查看对外解析的服务器。",
    "timezone": "只比较本机与出口的 UTC 时差。出差、夏令时或网络转发都可能导致差异，不需要据此更改时区。",
    "code": "只检查当前进程的网关和证书校验设置。Claude Code 可能有独立配置，本次未读取其会话或密钥。",
    "reputation": "用 Tor 出口库和信誉数据核对当前出口。机房、VPN 或代理标签单独出现时，不能说明地址有滥用记录。",
    "resolver": "本次由哪台递归服务器对外解析？这里对比它和公网出口的地区。浏览器的加密 DNS 可能走另一条线路。",
    "browser": "用默认浏览器访问回显服务，再与本机相同协议的公网出口对比。若日常使用其他浏览器，结果可能不同。",
    "webrtc": "比较本次浏览器 WebRTC 和 HTTPS 看到的同协议公网地址。两者一致也只能说明这次没有观察到额外地址。",
}


def explain_check(key, check):
    """每项只解释已观察到的证据，不展示地址和服务端原文。"""
    if check.reason in ("certificate", "tls", "redirect"):
        return "无法确认访问目标或安全连接。请先核对系统时间、证书与网络设置，暂勿输入账号或密钥。"
    if check.reason == "challenge":
        return "自动检查遇到了浏览器验证。请在官方页面手动确认，不要把验证码交给其他人。"
    if check.reason == "region":
        return "服务明确返回了地区限制。请按实际所在地核对官方支持范围，不能从这里推断账号状态。"
    if check.reason in ("network", "server", "rate", "unexpected", "denied"):
        return "未获得预期的服务响应。先查看官方状态和网络连接，稍后重试。单次失败无法判断账号状态。"
    if check.reason == "insecure":
        return "当前环境关闭了 Node 的证书校验。请恢复证书校验并核对证书来源后再使用。"
    if check.reason == "gateway":
        return "当前环境设置了自定义 API 地址。PureIP 仅探测官方入口，请自行核实网关归属和隐私条款。"
    if key == "browser" and check.reason == "browser_route":
        return "浏览器和本机的同协议出口不同。请核对浏览器的代理和网络设置，多个出口也可能是正常负载均衡。"
    if key == "browser" and check.reason == "incomplete":
        return "本次缺少可比较的浏览器或本机地址。请保留默认浏览器的检测页直到提示完成，再回到这里查看。"
    if key in ("ipv4", "ipv6"):
        if check.reason == "incomplete":
            return "这条线路的地址或归属地未能确认。超时不能证明没有该线路，网络稳定后可重新全检。"
        if check.status == STATUS_IDLE:
            return "系统明确报告这条线路没有可用路由。换网后情况可能变化，不需要为检测开启该协议。"
        return ("单独检查 %s 的公网出口。两种协议的地址天然不同，重点看地区是否一致。"
                "若跨区，请核对网络分流，归属地数据库也可能有误。" % ALL_LABELS[key].split()[0])
    if key == "resolver":
        if check.reason == "resolver":
            return "对外解析的服务器与公网出口跨区。公共 DNS 也可能跨区调度，请核对系统与浏览器的 DNS 设置后复测。"
        if check.reason == "incomplete":
            return "没有取得可比较的递归 DNS 地区。虚拟地址、拦截或查询超时都可能导致这一结果，请稍后重试。"
    if key == "webrtc":
        if check.reason == "rtc_split":
            return "同一浏览器通过 WebRTC 暴露了与 HTTPS 不同的公网地址。请核对浏览器隐私设置和网络分流后重测。"
        if check.reason == "rtc_visible":
            return "本页看到了数字地址，但证据不足以确认公网泄漏。请核对浏览器隐私设置，不必放宽权限。"
        if check.reason == "incomplete":
            return "没有完整的公网候选地址可供核对。可能是浏览器保护了隐私，也可能是连接超时，请勿为检测关闭保护。"
    if key == "reputation" and check.reason in ("abuse", "tor"):
        return "当前公网出口命中了公开名单。共享线路也可能有其他用户留下的记录，请核对网络来源。"
    return _EXPLANATIONS[key]


@dataclass
class ClaudeReport:
    checks: Dict[str, Check]
    headline: str
    advice: str
    status: str
    checked_at: str
    # 仅在本次运行中比较两次出口，不进入显示文本、剪贴板、配置或查询历史。
    address: str = field(repr=False, default="")
    finished: float = field(default_factory=time.monotonic)
    country: str = ""

    def remaining(self):
        now = time.monotonic()
        if now < self.finished:
            return 0.0
        # 先确定到期时刻，避免两次相减在满 60 秒时留下微小正数。
        return max(0.0, self.finished + VALID_SECONDS - now)

    def fresh(self):
        return self.remaining() > 0

    def can_open_web(self):
        # 官方网页可能单独要求浏览器验证。API 故障并不等于网页不可用。
        web = self.checks["web"]
        return (self.fresh() and self.status != STATUS_RISK
                and (web.status == STATUS_CLEAN or web.reason == "challenge")
                and self.checks["exit"].status == STATUS_CLEAN
                and self.checks["dns"].status != STATUS_WARN)

    def summary(self):
        stamp = self.checked_at + ("" if self.fresh() else "（结果已过期）")
        full = "webrtc" in self.checks
        title = "Claude 一键全检" if full else "Claude 快速检查"
        lines = ["PureIP · " + title + "  " + stamp, self.headline, self.advice, ""]
        lines.extend(ALL_LABELS[key] + "  " + check.detail for key, check in self.checks.items())
        note = ("DNS 仅代表本次系统查询，WebRTC 仅代表本次浏览器采样。" if full
                else "未测实际 DNS 出口、双栈及 WebRTC，可点击「一键全检」。")
        return "\n".join(lines + ["", SCOPE + ROUTING_NOTE, note])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """先检查 Location，绝不让 urllib 自动联系第三方或降级至 HTTP。"""

    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _get(url, deadline):
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=get_ssl_context()))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        return opener.open(request, timeout=env_check._remaining(deadline))
    except urllib.error.HTTPError as exc:
        return exc


def _json(url, deadline):
    with _get(url, deadline) as response:
        if response.geturl() != url or response.getcode() != 200:
            return {}
        data = json.loads(read_bounded(response, 64 * 1024))
        return data if isinstance(data, dict) else {}


def _endpoint(url, deadline):
    start = time.monotonic()
    current = url
    target = urllib.parse.urlsplit(url)
    redirect = Check(STATUS_RISK, "跳转异常，已停止请求", "redirect")
    try:
        for _ in range(3):
            with _get(current, deadline) as response:
                if response.geturl() != current:
                    return redirect
                if 300 <= response.getcode() < 400:
                    location = (response.headers or {}).get("Location", "")
                    dest = urllib.parse.urlsplit(urllib.parse.urljoin(current, location))
                    if not location or dest.scheme != "https" or dest.fragment or "\\" in location:
                        return redirect
                    # 只读官方限制提示，绝不向跳转目标提交登录信息。
                    if (dest.netloc in (target.netloc, "www.anthropic.com", "claude.ai")
                            and dest.path.strip("/").lower() in env_check.REGION_PAGES):
                        return Check(STATUS_RISK, "服务提示地区不支持", "region")
                    if (dest.netloc != target.netloc or url == env_check.CLAUDE_MESSAGES_URL or dest.query
                            or dest.path not in ("/", "/login", "/new")):
                        return redirect
                    current = dest.geturl()
                    continue
                level, detail, code, ms, reason = env_check._probe_response(
                    url, response, start, strict_claude=True)
                if level == STATUS_CLEAN:
                    detail = "可连接 · 证书通过"
                    if code in (401, 405):
                        detail = "接口已响应 (%d)" % code
                elif reason == "challenge":
                    detail = "需浏览器验证 (%d)" % code
                elif reason == "denied":
                    detail = "自动请求被拒绝 (%d)" % code
                elif code == 429:
                    detail, reason = "请求过多，请稍后再试 (429)", "rate"
                elif code >= 500 and not reason:
                    detail, reason = "服务暂时异常 (%d)" % code, "server"
                return Check(level, "%s · %d ms" % (detail, ms), reason or "")
        return Check(STATUS_WARN, "跳转次数过多", "unexpected")
    except ERRORS as exc:
        cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        if isinstance(cause, ssl.SSLCertVerificationError):
            return Check(STATUS_RISK, "证书验证失败，暂勿输入凭据", "certificate")
        if isinstance(cause, ssl.SSLError):
            return Check(STATUS_RISK, "无法建立安全连接", "tls")
        if isinstance(cause, socket.gaierror):
            return Check(STATUS_WARN, "域名解析失败", "network")
        if isinstance(cause, (TimeoutError, socket.timeout)):
            return Check(STATUS_WARN, "连接超时", "network")
        return Check(STATUS_WARN, "无法确认连接", "network")


def _official(deadline):
    components = _json(STATUS_URL, deadline).get("components")
    if not isinstance(components, list):
        return None
    names = {"claude.ai": "网页", "Claude API (api.anthropic.com)": "API",
             "api.anthropic.com": "API", "Claude Code": "Code",
             "Claude Console (platform.claude.com)": "控制台", "platform.claude.com": "控制台"}
    states = {"degraded_performance": "性能下降", "partial_outage": "部分故障",
              "major_outage": "中断", "under_maintenance": "维护中"}
    normal, issues = set(), []
    for component in components:
        if not isinstance(component, dict):
            continue
        name = names.get(str(component.get("name")))
        state = str(component.get("status"))
        if name and state in states:
            issues.append(name + " " + states[state])
        elif name and state == "operational":
            normal.add(name)
    if issues:
        return Check(STATUS_WARN, "、".join(issues), "incident")
    if normal == set(names.values()):
        return Check(STATUS_CLEAN, "网页、API、Code 和控制台运行正常")
    return None


def _egress(deadline):
    data = _json(EGRESS_URL, deadline)
    if data.get("success") is not True or not isinstance(data.get("ip"), str):
        return None
    ip = ipaddress.ip_address(data["ip"])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or "%" in data["ip"]:
        return None
    zone = data.get("timezone")
    offset = zone.get("offset") if isinstance(zone, dict) else None
    if type(offset) is not int or not -12 * 3600 <= offset <= 14 * 3600:
        offset = None
    return str(ip), env_check._country_code(data.get("country_code")), offset


def _exit_check(address, cc, previous):
    if not address:
        return Check(STATUS_WARN, "未获取公网出口，无法比较", "unknown")
    changed = previous and previous != address
    change_note = " · 出口已变化" if changed else ""
    if not cc:
        return Check(STATUS_WARN, "无法确定出口地区" + change_note, "unknown")
    if cc not in REGION_CODES:
        return Check(STATUS_WARN, cc + " · 需核对官方支持地区" + change_note, "policy")
    if changed:
        return Check(STATUS_WARN, cc + " · 与上次检查的 IP 不同", "changed")
    return Check(STATUS_CLEAN, cc + (" · 与上次检查相同" if previous else " · 首次检查"))


def _dns_check(servers, cc):
    if not servers:
        return Check(STATUS_IDLE, "未能读取 DNS 配置")
    if cc and cc != "CN" and env_check.CN_PUBLIC_DNS.intersection(servers):
        return Check(STATUS_WARN, "含中国大陆公共 DNS，可能与出口不同", "dns")
    if all(ip.is_private or ip.is_loopback or ip in env_check.VIRTUAL_DNS for ip in servers.values()):
        return Check(STATUS_IDLE, "本地或虚拟解析器，上游未知", "dns_local")
    return Check(STATUS_IDLE, "已读取配置，实际解析出口未知", "dns_config")


def _timezone(offset):
    local = env_check.local_tz_offset_seconds()
    text = "本机 " + format_tz_offset(local)
    if offset is None:
        return Check(STATUS_IDLE, text + " · 出口时区未知")
    if offset != local:
        return Check(STATUS_IDLE, text + " · 出口 " + format_tz_offset(offset) + "，仅供参考")
    return Check(STATUS_CLEAN, text + " · 与出口一致")


def _code_environment():
    # 只检查当前进程可见的网络设置，不回显地址或探测用户配置的网关。
    if os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
        return Check(STATUS_RISK, "环境变量关闭了 Node 证书校验", "insecure")
    base = os.environ.get("ANTHROPIC_BASE_URL", "").strip().rstrip("/")
    if base and base.lower() != "https://api.anthropic.com":
        return Check(STATUS_WARN, "自定义 API 地址未测试，请确认服务方", "gateway")
    return Check(STATUS_IDLE, "仅测官方入口，未读取客户端配置")


def _conclusion(checks):
    reasons = {item.reason for item in checks.values()}
    for key, check in checks.items():
        if check.reason in ("certificate", "tls", "redirect", "insecure"):
            issue = {"certificate": "证书异常", "tls": "连接不安全", "redirect": "跳转异常",
                     "insecure": "已关闭证书校验"}[check.reason]
            return STATUS_RISK, LABELS[key] + issue, "暂勿输入账号或密钥，请核对网络和证书。"
    if "region" in reasons:
        return STATUS_RISK, "服务提示地区受限", "请核对 Anthropic 官方支持地区。"
    if "rtc_split" in reasons:
        return STATUS_RISK, "WebRTC 暴露了不同的公网地址", "请先核对浏览器隐私设置和网络线路。"
    if "split" in reasons:
        return STATUS_RISK, "公网出口地区不一致", "可能存在分流，请核对 IPv4、IPv6 和当前网络。"
    if "tor" in reasons:
        return STATUS_RISK, "出口命中 Tor 节点库", "请确认当前网络来源，暂勿输入敏感信息。"
    if "policy" in reasons:
        return STATUS_WARN, "请核对服务覆盖地区", "请按实际所在地确认使用资格。"
    if "changed" in reasons:
        return STATUS_WARN, "公网出口发生变化", "如已换网，请在连接稳定后重新检查。"
    if "browser_route" in reasons or "route" in reasons:
        return STATUS_WARN, "检测到不同的网络出口", "请核对浏览器和系统的线路差异，可能存在分流。"
    if "resolver" in reasons:
        return STATUS_WARN, "DNS 与出口地区不同", "公共 DNS 也可能跨区，请核对解析设置。"
    if "rtc_visible" in reasons:
        return STATUS_WARN, "浏览器可见额外地址", "请检查浏览器的 WebRTC 隐私设置。"
    if "abuse" in reasons:
        return STATUS_WARN, "出口有滥用记录", "请核对网络来源，共享地址也可能有历史记录。"
    if "incident" in reasons:
        return STATUS_WARN, "官方报告服务异常", "请查看下方受影响的服务，稍后重试。"
    if "gateway" in reasons:
        return STATUS_WARN, "请核实自定义网关", "确认服务方可信前，请勿发送密钥或代码。"
    if checks["web"].reason == "challenge":
        return STATUS_WARN, "网页需要浏览器验证", "请仅在 claude.ai 上完成验证。"
    if "denied" in reasons or "challenge" in reasons:
        return STATUS_WARN, "自动请求遇到验证或拒绝", "请稍后重试，无法据此判断账号状态。"
    if "rate" in reasons or "server" in reasons:
        return STATUS_WARN, "部分服务暂不可用", "请稍后再试，无需反复登录。"
    for key in ENDPOINTS:
        if checks[key].status != STATUS_CLEAN:
            return STATUS_WARN, LABELS[key] + "连接未确认", "请检查网络后重试。"
    if "dns" in reasons:
        return STATUS_WARN, "请核对 DNS 配置", "配置与出口有差异，实际使用的解析器可能不同。"
    if "unknown" in reasons:
        return STATUS_WARN, "入口可达，信息不全", "出口或官方状态尚未确认，请稍后重试。"
    if "incomplete" in reasons:
        return STATUS_WARN, "部分项目未能确认", "查看标为「未确认」的项目，稍后可重新全检。"
    if "webrtc" in checks:
        return STATUS_CLEAN, "本次全检未发现明显异常", "仅代表本次网络采样，换网后请重新全检。"
    return STATUS_CLEAN, "Claude 入口可连接", "请认准 claude.ai，换网后重新检查。"


def _attempt(job):
    try:
        return job()
    except ERRORS:
        return None


def run_claude_check(previous="", timeout=5):
    """六项并行共享预算。未完成的检查保留为未知，绝不计作通过。"""
    timeout = max(0, min(timeout, 5))
    deadline = time.monotonic() + timeout
    jobs = [partial(_endpoint, url, deadline) for url in ENDPOINTS.values()]
    jobs.extend((partial(_official, deadline), partial(_egress, deadline),
                 partial(env_check.configured_dns, timeout)))
    results = parallel([partial(_attempt, job) for job in jobs], timeout)
    missing = Check(STATUS_WARN, "检查未完成，请重试", "unknown")
    checks = {key: value or missing for key, value in zip(ENDPOINTS, results)}
    official, egress, dns = results[-3:]
    address, cc, offset = egress or ("", None, None)
    checks.update(official=official or missing, exit=_exit_check(address, cc, previous),
                  dns=_dns_check(dns, cc), timezone=_timezone(offset), code=_code_environment())
    status, headline, advice = _conclusion(checks)
    return ClaudeReport(checks, headline, advice, status, time.strftime("%Y-%m-%d %H:%M:%S"),
                        address, country=cc or "")
