"""将批量查询与日志扫描结果转换为 CSV 或防火墙封禁规则。"""

import csv
import io
import ipaddress


def bulk_rows_to_csv(rows, invalid) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["IP", "国家代码", "国家", "地区", "城市", "ASN", "组织", "网段",
                     "连接类型", "VPN", "代理", "Tor", "托管", "错误"])

    for ip, info, error in rows:
        info = info or {}
        security = info.get("sec") or {}
        fields = [info.get(key) for key in (
            "cc", "country", "region", "city", "asn", "org", "route", "conn_type",
        )]
        flags = [{True: "是", False: "否"}.get(security.get(key))
                 for key in ("vpn", "proxy", "tor", "hosting")]
        writer.writerow([ip, *fields, *flags, error])

    for ip in invalid:
        writer.writerow([ip] + [""] * 12 + ["不是合法 IP"])
    return output.getvalue()


_LEVEL_TEXT = {
    "risk": "高风险",
    "warn": "注意",
    "clean": "纯净",
    "error": "查询失败",
}


def scan_rows_to_csv(entries, invalid=()) -> str:
    """将日志风险扫描结果导出为含风险分、等级与出现次数的 CSV。"""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([
        "IP", "出现次数", "风险分", "风险等级", "结论", "国家代码", "国家", "城市",
        "ASN", "组织", "网段", "VPN", "代理", "Tor", "托管", "扣分原因", "错误",
    ])
    for item in entries:
        info = item.get("info") or {}
        security = info.get("sec") or {}
        score = item.get("score", -1)
        score_text = "" if score < 0 else score
        flags = [{True: "是", False: "否"}.get(security.get(key))
                 for key in ("vpn", "proxy", "tor", "hosting")]
        writer.writerow([
            item.get("ip", ""),
            item.get("count", 1),
            score_text,
            _LEVEL_TEXT.get(item.get("level"), item.get("level") or ""),
            item.get("label", ""),
            info.get("cc"),
            info.get("country"),
            info.get("city"),
            info.get("asn"),
            info.get("org"),
            info.get("route"),
            *flags,
            "；".join(item.get("reasons") or ()),
            item.get("error") or "",
        ])
    for ip in invalid:
        writer.writerow([ip, "", "", "非法", "不是合法 IP"] + [""] * 11 + ["不是合法 IP"])
    return output.getvalue()


BLOCKLIST_FORMATS = (
    ("nginx", "Nginx deny 规则"),
    ("iptables", "Linux iptables / ip6tables"),
    ("netsh", "Windows 防火墙 netsh"),
    ("plain", "纯 IP 列表（每行一个）"),
)


def export_blocklist(entries, fmt="nginx") -> str:
    """将扫描结果中的合法 IP 导出为常见防火墙封禁规则。"""
    valid_ips = []
    seen = set()
    for item in entries:
        raw = item.get("ip") if isinstance(item, dict) else str(item)
        try:
            addr = ipaddress.ip_address((raw or "").strip())
        except ValueError:
            continue
        text = str(addr)
        if text not in seen:
            seen.add(text)
            valid_ips.append((text, addr.version))

    if fmt == "plain":
        return "\n".join(ip for ip, _ in valid_ips)
    if fmt == "nginx":
        lines = ["# PureIP 入站风险封禁规则（共 %d 个 IP）" % len(valid_ips)]
        lines.extend("deny %s;" % ip for ip, _ in valid_ips)
        return "\n".join(lines)
    if fmt == "iptables":
        lines = ["# PureIP 入站风险封禁命令（共 %d 个 IP）" % len(valid_ips)]
        for ip, version in valid_ips:
            cmd = "ip6tables" if version == 6 else "iptables"
            lines.append("%s -A INPUT -s %s -j DROP" % (cmd, ip))
        return "\n".join(lines)
    if fmt == "netsh":
        lines = ["REM PureIP 入站风险封禁脚本（共 %d 个 IP，请以管理员身份运行）" % len(valid_ips)]
        for ip, _ in valid_ips:
            lines.append(
                'netsh advfirewall firewall add rule name="PureIP Block %s" '
                'dir=in action=block remoteip=%s' % (ip, ip)
            )
        return "\n".join(lines)
    raise ValueError("Unsupported blocklist format: %s" % fmt)

