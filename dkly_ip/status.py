"""评估 IP 出口纯净度并生成标题栏与托盘摘要。"""

from typing import Optional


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
)

WARN_FLAGS = (
    ("hosting", "托管"),
    ("relay", "中继"),
)


def assess_ip(info) -> dict:
    """按方案 B 评估 IP 状态：高危红感叹号、仅托管/中继黄注意、其余绿纯净。"""
    if not isinstance(info, dict):
        return {
            "level": STATUS_RISK,
            "headline": "检测异常",
            "risk_flags": [],
            "warn_flags": [],
        }
    if info.get("bogon"):
        return {
            "level": STATUS_WARN,
            "headline": "私有 / 保留地址",
            "risk_flags": [],
            "warn_flags": ["保留地址"],
        }

    sec = info.get("sec") or {}
    risk_flags = [label for key, label in RISK_FLAGS if sec.get(key)]
    warn_flags = [label for key, label in WARN_FLAGS if sec.get(key)]
    conn_label = CONN_LABEL.get(info.get("conn_type") or "")

    if risk_flags:
        return {
            "level": STATUS_RISK,
            "headline": "存在风险 · " + " / ".join(risk_flags),
            "risk_flags": risk_flags,
            "warn_flags": warn_flags,
        }
    if warn_flags:
        return {
            "level": STATUS_WARN,
            "headline": "注意 · " + " / ".join(warn_flags),
            "risk_flags": [],
            "warn_flags": warn_flags,
        }
    headline = "出口纯净 · " + conn_label if conn_label else "出口纯净"
    return {
        "level": STATUS_CLEAN,
        "headline": headline,
        "risk_flags": [],
        "warn_flags": [],
    }


def format_bar_summary(info, assessment) -> str:
    """生成收起状态栏显示的精简出口摘要。"""
    if not isinstance(info, dict) or not isinstance(assessment, dict):
        return "DKLY IP TERMINAL"
    ip = info.get("ip") or ""
    cc = info.get("cc") or ""
    level = assessment.get("level")
    if level == STATUS_RISK:
        tag = "/".join(assessment.get("risk_flags") or ["风险"])
        head = " · ".join(x for x in (cc, ip, tag) if x)
    elif level == STATUS_WARN:
        tag = "/".join(assessment.get("warn_flags") or ["注意"])
        head = " · ".join(x for x in (cc, ip, tag) if x)
    else:
        head = " · ".join(x for x in (cc, ip, "纯净") if x)
    return head[:38] if head else "DKLY IP TERMINAL"


def format_tray_tooltip(info, assessment) -> str:
    """生成 Windows 系统托盘悬停文本（不超过 127 字符）。"""
    if not isinstance(info, dict) or not isinstance(assessment, dict):
        return "dkly IP Terminal"
    ip = info.get("ip") or "未知 IP"
    cc = info.get("cc") or ""
    city = info.get("city") or ""
    place = " ".join(x for x in (cc, city) if x)
    headline = assessment.get("headline") or ""
    detail = " · ".join(x for x in (place, headline) if x)
    tip = "dkly IP Terminal\n%s\n%s" % (ip, detail) if detail else "dkly IP Terminal\n%s" % ip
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
