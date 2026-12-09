"""本机环境一致性体检、0–100 综合风险评分与 AI/常用服务连通性测速。"""

import http.client
import locale
import socket
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from .api import UA, _ssl_context
from .formatting import format_tz_offset
from .status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN


PROBE_SERVICES = (
    ("Claude", "https://claude.ai"),
    ("ChatGPT", "https://chatgpt.com"),
    ("Gemini", "https://gemini.google.com"),
    ("Google", "https://www.google.com/generate_204"),
    ("GitHub", "https://github.com"),
)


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
    ip_cc = ((ip_info.get("cc") or "") if isinstance(ip_info, dict) else "").upper()

    if ip_offset is None:
        tz_match = None
        tz_detail = "本机 %s · 出口时区未知（填免费 key 可比对）" % local_tz_str
    elif int(ip_offset) == int(local_offset):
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
        "ip_tz_offset": int(ip_offset) if ip_offset is not None else None,
        "tz_match": tz_match,
        "tz_detail": tz_detail,
        "locale": sys_locale,
        "is_zh_locale": is_zh,
        "locale_warn": locale_warn,
        "locale_detail": locale_detail,
        "dual_stack_status": None,
        "dual_stack_detail": "待接入双栈出口检测",
        "dns_leak_status": None,
        "dns_leak_detail": "待接入 DNS 出口检测",
        "native_status": None,
        "native_detail": "待接入原生/广播 IP 判定",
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
            reasons.append("DNS 解析出口存在泄漏 (+15)")
        if env.get("native_status") == STATUS_WARN:
            score += 10
            reasons.append("疑似广播/非原生 IP (+10)")

    score = max(0, min(100, score))
    if score <= 15:
        level, label = STATUS_CLEAN, "极度纯净"
    elif score <= 35:
        level = STATUS_WARN if (sec.get("hosting") or sec.get("relay")) else STATUS_CLEAN
        label = "较纯净" if level == STATUS_CLEAN else "机房注意"
    elif score <= 55:
        level, label = STATUS_WARN, "轻微风险"
    else:
        level, label = STATUS_RISK, "高风险"
    return {"score": score, "level": level, "label": label, "reasons": reasons}


def probe_service(name, url, timeout=6) -> dict:
    """测试单个目标服务的连通性与响应延迟（ms）。"""
    headers = {"User-Agent": UA, "Accept": "*/*"}
    req = urllib.request.Request(url, headers=headers, method="HEAD")
    ctx = _ssl_context()
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            code = getattr(resp, "status", 200) or 200
            ms = int((time.monotonic() - start) * 1000)
            return {
                "name": name, "url": url, "status": STATUS_CLEAN,
                "code": code, "ms": ms, "summary": "可用 · %dms" % ms,
            }
    except urllib.error.HTTPError as exc:
        code = exc.code
        ms = int((time.monotonic() - start) * 1000)
        if code in (200, 204, 301, 302, 303, 307, 308, 405):
            return {
                "name": name, "url": url, "status": STATUS_CLEAN,
                "code": code, "ms": ms, "summary": "可用 · %dms" % ms,
            }
        if code == 451:
            return {
                "name": name, "url": url, "status": STATUS_RISK,
                "code": code, "ms": ms, "summary": "地区受限 (451) · %dms" % ms,
            }
        if code == 403:
            return {
                "name": name, "url": url, "status": STATUS_WARN,
                "code": code, "ms": ms, "summary": "有盾/受限 (403) · %dms" % ms,
            }
        return {
            "name": name, "url": url, "status": STATUS_WARN,
            "code": code, "ms": ms, "summary": "HTTP %d · %dms" % (code, ms),
        }
    except (socket.timeout, TimeoutError):
        return {
            "name": name, "url": url, "status": STATUS_RISK,
            "code": None, "ms": None, "summary": "连接超时",
        }
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, socket.timeout):
            summary = "连接超时"
        else:
            summary = "无法连接"
        return {
            "name": name, "url": url, "status": STATUS_RISK,
            "code": None, "ms": None, "summary": summary,
        }
    except (OSError, http.client.HTTPException):
        return {
            "name": name, "url": url, "status": STATUS_RISK,
            "code": None, "ms": None, "summary": "连接中断",
        }


def probe_all_services(services=PROBE_SERVICES, timeout=6) -> list:
    """并发检测全部预设服务，保持原始顺序返回结果列表。"""
    with ThreadPoolExecutor(max_workers=min(6, max(1, len(services)))) as pool:
        futures = [pool.submit(probe_service, name, url, timeout) for name, url in services]
        return [f.result() for f in futures]
