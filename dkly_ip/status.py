"""评估 IP 出口纯净度并生成标题栏与托盘摘要。"""

from typing import Optional

from .reputation import build_reputation
from .threat_feeds import TOR_SOURCE


STATUS_IDLE = "idle"
STATUS_BUSY = "busy"
STATUS_CLEAN = "clean"
STATUS_WARN = "warn"
STATUS_RISK = "risk"

CONN_LABEL = {
    "isp": "家庭/ISP",
    "business": "企业",
    "hosting": "机房托管",
    "education": "教育网",
    "government": "政府",
}

RISK_FLAGS = (
    ("vpn", "VPN"),
    ("proxy", "代理"),
    ("tor", "Tor"),
    ("threat", "威胁"),
    ("abuser", "滥用"),
    ("attacker", "攻击源"),
    ("crawler", "爬虫"),
)

DIMENSIONS = (
    ("line", "线路属性", 35),
    ("anonymity", "匿名与代理", 45),
    ("reputation", "信誉与黑名单", 45),
    ("environment", "原生与环境一致", 25),
    ("ai", "AI 平台实测风控", 20),
)
AI_SERVICES = frozenset(("Claude", "ChatGPT", "Gemini"))


def _dimension(label, cap, signals):
    items = []
    score = 0
    for name, points in signals:
        applied = min(points, cap - score)
        items.append({"label": name, "points": points, "applied": applied})
        score += applied
    return {"label": label, "score": score, "cap": cap, "items": items}


def _reason(item):
    if item["points"] == item["applied"]:
        return "%s (+%d)" % (item["label"], item["points"])
    return "%s (+%d，按维度上限计 +%d)" % (item["label"], item["points"], item["applied"])


def compute_risk_score(info, env=None, reputation=None, probes=()) -> dict:
    """使用统一的五维分数、证据级别和等级评估一个 IP。"""
    dimensions = {key: _dimension(label, cap, ()) for key, label, cap in DIMENSIONS}
    if not isinstance(info, dict):
        return {"score": 100, "level": STATUS_RISK, "label": "检测异常", "headline": "检测异常",
                "reasons": ["未获取到 IP 数据"], "dimensions": dimensions,
                "risk_flags": [], "warn_flags": []}
    if info.get("bogon"):
        return {"score": 50, "level": STATUS_WARN, "label": "保留地址", "headline": "私有 / 保留地址",
                "reasons": ["私有或保留网段（特殊分类，50 分）"], "dimensions": dimensions,
                "risk_flags": [], "warn_flags": ["保留地址"]}

    rep = reputation or build_reputation(info)
    env = env or {}
    line = rep["line_type"]
    points = {"datacenter": 30, "unknown": 15, "business": 10, "institution": 10,
              "residential": 0, "mobile": 0}[line]
    line_signals = [(rep["line_label"], points)] if points else []
    hits = {key: item["hits"] for key, item in rep["signals"].items()}
    anonymity = []
    if hits["tor"]:
        tor_label = "命中 Tor（%s）" % TOR_SOURCE if TOR_SOURCE in rep["signals"]["tor"]["sources"] else "命中 Tor"
        anonymity.append((tor_label, 50))
    if hits["proxy"]:
        anonymity.append(("命中代理（%d 源）" % hits["proxy"], 35 if hits["proxy"] > 1 else 20))
    if hits["vpn"]:
        anonymity.append(("命中 VPN（%d 源）" % hits["vpn"], 30 if hits["vpn"] > 1 else 25))
    if hits["relay"]:
        anonymity.append(("网络中继节点", 15))

    dnsbl = rep["dnsbl"]
    lists = dnsbl["hits"]
    reputation_signals = []
    if lists:
        reputation_signals.append(("DNSBL 命中 %d 个（%s）" % (len(lists), "、".join(lists)),
                                   20 * min(len(lists), 2)))
    for key, label, points in (
        ("threat", "命中威胁", 40), ("attacker", "命中攻击源", 40),
        ("abuser", "存在滥用记录", 30), ("crawler", "命中爬虫特征", 25),
    ):
        if hits[key]:
            reputation_signals.append((label, points))
    abuse = rep["abuser_score"]
    if abuse and abuse["rank"] >= 2:
        reputation_signals.append(("ipapi.is 网段滥用分 %s" % abuse["label"], 25 if abuse["rank"] >= 3 else 15))

    environment = [
        (label, points) for matched, label, points in (
            (env.get("dual_stack_status") == STATUS_RISK, "IPv4/IPv6 出口分流泄漏", 20),
            (env.get("dns_leak_status") == STATUS_RISK, "系统 DNS 配置提示潜在泄漏", 15),
            (env.get("native_status") == STATUS_WARN, "疑似广播/非原生 IP", 10),
            (env.get("tz_match") is False, "系统与出口时区不一致", 10),
            (env.get("locale_warn"), "系统语言区域与出口不一致", 5),
        ) if matched
    ]

    region = []
    challenges = []
    for probe in probes:
        name = probe.get("name")
        if name in AI_SERVICES:
            if probe.get("finding") == "region":
                region.append(name)
            elif probe.get("finding") == "challenge" and probe.get("code") == 403:
                challenges.append(name)
    ai = [("AI 地区不支持（%s）" % "、".join(region), 15)] if region else []
    if challenges:
        ai.append(("AI 风控/人机盾（%s）" % "、".join(challenges), 5 * min(len(challenges), 2)))

    for (key, label, cap), items in zip(DIMENSIONS, (line_signals, anonymity, reputation_signals, environment, ai)):
        dimensions[key] = _dimension(label, cap, items)
    raw_score = sum(dimension["score"] for dimension in dimensions.values())
    score = min(100, raw_score)
    reasons = [_reason(item) for dim in dimensions.values() for item in dim["items"]]
    if raw_score > 100:
        reasons.append("维度合计 %d 分，综合分按 100 分封顶" % raw_score)

    risk_flags = [label for key, label in RISK_FLAGS if hits[key]]
    if lists:
        risk_flags.append("DNSBL")
    if env.get("dual_stack_status") == STATUS_RISK:
        risk_flags.append("双栈泄漏")
    if env.get("dns_leak_status") == STATUS_RISK:
        risk_flags.append("DNS 潜在泄漏")
    warn_flags = ["机房托管"] if rep["is_datacenter"] else []
    if hits["relay"]:
        warn_flags.append("中继")
    if line == "unknown":
        warn_flags.append("未知线路")
    if env.get("native_status") == STATUS_WARN:
        warn_flags.append("疑似广播")
    if ai:
        warn_flags.append("AI 访问受限")
    has_risk = bool(anonymity or reputation_signals or ai or risk_flags or warn_flags)
    clean_ai = {probe.get("name") for probe in probes if probe.get("status") == STATUS_CLEAN}
    ai_ok = (not probes) or (AI_SERVICES <= clean_ai)
    tz_ok = env.get("tz_match") is not False
    clean_residential = (line in ("residential", "mobile") and not environment
                         and not has_risk and ai_ok and tz_ok)
    if score >= 56:
        level, label = STATUS_RISK, "高风险"
        headline = "存在风险 · " + " / ".join(risk_flags or warn_flags or [label])
    elif score >= 31 or (has_risk and warn_flags != ["未知线路"]):
        level, label = STATUS_WARN, "机房 / 注意"
        headline = "注意 · " + " / ".join(warn_flags or risk_flags or [label])
    elif score <= 15 and clean_residential:
        level, label = STATUS_CLEAN, "极度纯净"
        headline = "极度纯净 · " + rep["line_label"]
    elif score <= 30 and not anonymity and not reputation_signals and not risk_flags:
        level, label = STATUS_CLEAN, "较纯净"
        headline = "较纯净 · " + rep["line_label"]
    else:
        level, label = STATUS_WARN, "注意"
        headline = "注意 · " + " / ".join(warn_flags or [rep["line_label"]])
    return {"score": score, "level": level, "label": label, "headline": headline, "reasons": reasons,
            "dimensions": dimensions, "risk_flags": risk_flags, "warn_flags": warn_flags}


def assess_ip(info, env=None, reputation=None, probes=()) -> dict:
    """主窗口和托盘使用与深度体检相同的评分。"""
    return compute_risk_score(info, env, reputation, probes)


def format_bar_summary(info, assessment) -> str:
    """生成收起状态栏显示的精简出口摘要。"""
    if not isinstance(info, dict) or not isinstance(assessment, dict):
        return "PUREIP"
    ip = info.get("ip") or ""
    cc = info.get("cc") or ""
    level = assessment.get("level")
    if level == STATUS_RISK:
        tag = "/".join(assessment.get("risk_flags") or ["风险"])
        head = " · ".join(x for x in (cc, ip, tag) if x)
    elif level == STATUS_WARN:
        tag = "/".join(assessment.get("warn_flags") or assessment.get("risk_flags")
                       or [assessment.get("label") or "注意"])
        head = " · ".join(x for x in (cc, ip, tag) if x)
    else:
        head = " · ".join(x for x in (cc, ip, "纯净") if x)
    return head[:38] if head else "PUREIP"


def format_tray_tooltip(info, assessment) -> str:
    """生成 Windows 系统托盘悬停文本（不超过 127 字符）。"""
    if not isinstance(info, dict) or not isinstance(assessment, dict):
        return "PureIP"
    ip = info.get("ip") or "未知 IP"
    cc = info.get("cc") or ""
    city = info.get("city") or ""
    place = " ".join(x for x in (cc, city) if x)
    headline = assessment.get("headline") or ""
    detail = " · ".join(x for x in (place, headline) if x)
    tip = "PureIP\n%s\n%s" % (ip, detail) if detail else "PureIP\n%s" % ip
    return tip[:127]


def detect_egress_change(previous, current_info, current_assessment) -> Optional[dict]:
    """比较两次本机出口检测结果，返回变化摘要或 None。"""
    if not isinstance(current_info, dict) or not isinstance(current_assessment, dict):
        return None
    new_ip = current_info.get("ip") or ""
    new_cc = current_info.get("cc") or ""
    new_level = current_assessment.get("level") or STATUS_IDLE
    if not previous:
        return None

    old_ip = previous.get("ip") or ""
    old_cc = previous.get("cc") or ""
    old_level = previous.get("level") or STATUS_IDLE

    changed_ip = bool(old_ip and new_ip and old_ip != new_ip)
    became_risk = (new_level == STATUS_RISK and old_level != STATUS_RISK)
    if not changed_ip and not became_risk:
        return None

    old_label = "%s (%s)" % (old_ip, old_cc) if old_cc else old_ip
    new_label = "%s (%s)" % (new_ip, new_cc) if new_cc else new_ip
    if changed_ip:
        message = "出口已变更：%s → %s" % (old_label, new_label)
    else:
        message = "出口状态变更为风险：%s" % new_label
    return {
        "changed_ip": changed_ip,
        "became_risk": became_risk,
        "old_ip": old_ip,
        "new_ip": new_ip,
        "message": message,
    }
