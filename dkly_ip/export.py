"""将批量查询结果转换为 CSV。"""

import csv
import io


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
