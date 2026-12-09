"""将免 key 与带 key 的 IP 响应转成统一格式。"""

import re


def norm_keyless(data):
    sec = data.get("security") or {}
    return {
        "source": "keyless",
        "ip": data.get("ip"),
        "type": data.get("type") or ("IPv6" if ":" in (data.get("ip") or "") else "IPv4"),
        "hostname": data.get("hostname") or data.get("reverse"),
        "country": data.get("country"),
        "cc": data.get("country_code"),
        "continent": data.get("continent"),
        "region": data.get("region"),
        "city": data.get("city"),
        "postal": data.get("postal"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "tz": data.get("timezone"),
        "tz_abbr": None,
        "tz_offset": None,
        "asn": data.get("asn"),
        "org": data.get("org") or data.get("isp"),
        "route": data.get("route"),
        "conn_type": data.get("connection_type"),
        "company_type": None,
        "currency": None,
        "in_eu": None,
        "bogon": bool(data.get("bogon")),
        "note": data.get("note"),
        "sec": {
            "vpn": sec.get("vpn"),
            "proxy": sec.get("proxy"),
            "tor": sec.get("tor"),
            "hosting": sec.get("hosting"),
            "relay": None,
            "abuser": None,
            "attacker": None,
            "threat": None,
        },
    }


def norm_keyed(data):
    loc = data.get("location") or {}
    country = loc.get("country") or {}
    region = loc.get("region") or {}
    conn = data.get("connection") or {}
    sec = data.get("security") or {}
    tz = data.get("time_zone") or {}
    comp = data.get("company") or {}
    cur = data.get("currency") or {}
    return {
        "source": "keyed",
        "ip": data.get("ip"),
        "type": data.get("type") or ("IPv6" if ":" in (data.get("ip") or "") else "IPv4"),
        "hostname": data.get("hostname") or data.get("reverse"),
        "country": country.get("name"),
        "cc": country.get("code"),
        "continent": (loc.get("continent") or {}).get("name"),
        "region": region.get("name"),
        "city": loc.get("city"),
        "postal": loc.get("postal"),
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
        "tz": tz.get("id"),
        "tz_abbr": tz.get("abbreviation"),
        "tz_offset": tz.get("offset"),
        "asn": conn.get("asn"),
        "org": conn.get("organization") or comp.get("name"),
        "route": conn.get("route"),
        "conn_type": conn.get("type"),
        "company_type": comp.get("type"),
        "currency": cur.get("code"),
        "in_eu": loc.get("in_eu"),
        "bogon": bool(sec.get("is_bogon")),
        "note": None,
        "sec": {
            "vpn": sec.get("is_vpn"),
            "proxy": sec.get("is_proxy"),
            "tor": sec.get("is_tor") or sec.get("is_tor_exit"),
            "hosting": sec.get("is_cloud_provider"),
            "relay": sec.get("is_relay"),
            "abuser": sec.get("is_abuser"),
            "attacker": sec.get("is_attacker"),
            "threat": sec.get("is_threat"),
        },
    }


def norm_ipwhois(data):
    connection = data.get("connection")
    timezone = data.get("timezone")
    connection = connection if isinstance(connection, dict) else {}
    timezone = timezone if isinstance(timezone, dict) else {}
    sec = data.get("security")
    result = norm_keyless(dict(data, asn=connection.get("asn"),
                               org=connection.get("org") or connection.get("isp"),
                               timezone=timezone.get("id"), security=sec if isinstance(sec, dict) else {}))
    result.update(source="ipwho.is", tz_abbr=timezone.get("abbr"),
                  tz_offset=timezone.get("offset") if isinstance(timezone.get("offset"), int) else None)
    return result


def norm_ip_api(data):
    asn = re.match(r"AS(\d+)\b", str(data.get("as") or ""), re.I)
    connection_type = ("hosting" if data.get("hosting") is True else
                       "mobile" if data.get("mobile") is True else None)
    result = norm_keyless(dict(data, ip=data.get("query"), country_code=data.get("countryCode"),
                               region=data.get("regionName"), asn=int(asn[1]) if asn else None,
                               connection_type=connection_type, security={
                                   "proxy": data.get("proxy"), "hosting": data.get("hosting")}))
    result["source"] = "ip-api.com"
    return result
