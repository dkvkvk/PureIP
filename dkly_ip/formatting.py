"""将查询结果转成适合展示或复制的文本。"""


def clip(text, width=44):
    text = str(text or "")
    return text if len(text) <= width else text[:width - 1] + "…"


def dns_lines(data, limit=6):
    records = data.get("records") or {}
    out = []
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR"):
        rows = records.get(rtype) or []
        if not rows:
            continue
        shown = []
        for row in rows[:limit]:
            if rtype in ("A", "AAAA"):
                item = row.get("ip") or ""
                info = row.get("info") or {}
                tag = " ".join(x for x in (info.get("cc"), info.get("org")) if x)
                if tag:
                    item = "%s  (%s)" % (item, tag)
                shown.append(item)
            elif rtype == "MX":
                shown.append("%s %s" % (row.get("priority"), clip(row.get("target") or "∅")))
            elif rtype == "PTR":
                shown.append(clip(row.get("name") or ""))
            else:
                shown.append(clip(row.get("target") or row.get("value") or ""))
        if len(rows) > limit:
            shown.append("… +%d" % (len(rows) - limit))
        out.append((rtype, shown))
    return out


def summarize(result):
    if result.get("kind") == "dns":
        data = result["data"]
        parts = []
        for rtype, rows in dns_lines(data, 2):
            parts.append("%s:%s" % (rtype, rows[0] if rows else ""))
        return " ".join(parts)[:90]
    info = result["data"]
    bits = [x for x in (info.get("country"), info.get("city")) if x]
    return " · ".join(bits)[:90] or "无位置数据"


def copy_text(result):
    if result["kind"] == "error":
        text = "ERROR %s" % result["error"]
    elif result["kind"] == "dns":
        text = "\n".join("%s %s" % (t, r) for t, rows in dns_lines(result["data"], 10)
                         for r in rows)
    elif result["kind"] == "web":
        data = result["data"]
        text = "\n".join(["%s · %s · %d/100" % (data["host"], data["label"], data["score"]),
                          *web_guard_lines(data)])
    else:
        info = result["data"]
        text = "\n".join([
            "%s (%s)" % (info.get("ip"), info.get("type")),
            " ".join(x for x in (info.get("country"), info.get("region"), info.get("city")) if x),
            " ".join(x for x in (info.get("org"), "AS%s" % info.get("asn") if info.get("asn") else None,
                                 info.get("route")) if x),
            info.get("tz") or "",
        ])
    return text.strip()


def web_guard_lines(data):
    coverage = "命中钓鱼库" if data["feed_hit"] else (
        "已比对本地库，未命中" if data["feed_available"] else "本地库暂不可用")
    return ["TLS：%s" % (data["tls_detail"] or "—"), "落地 IP：%s" % (data["ip_detail"] or "—"),
            "OpenPhish：" + coverage, *(data["reasons"] or ["暂无扣分项"])]


def format_tz_offset(seconds):
    minutes = int(abs(seconds) // 60)
    hours, minutes = divmod(minutes, 60)
    sign = "-" if seconds < 0 else "+"
    return "UTC%s%02d:%02d" % (sign, hours, minutes)
