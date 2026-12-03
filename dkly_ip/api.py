import json
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .normalize import norm_keyed, norm_keyless
from .validate import is_ip


HOST = "https://ipinfo.dkly.net"
API = HOST + "/api"
UA = "dkly-ip-terminal/" + __version__
TIMEOUT = 12


class ApiError(Exception):
    def __init__(self, message, code=""):
        Exception.__init__(self, message)
        self.code = code


def http_json(url, api_key=None):
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            raise ApiError("HTTP %s" % exc.code, "HTTP_%s" % exc.code)
        err = body.get("error") if isinstance(body.get("error"), dict) else body
        raise ApiError(err.get("message") or ("HTTP %s" % exc.code), err.get("code", ""))
    except urllib.error.URLError as exc:
        raise ApiError("网络不通：%s" % (exc.reason,), "NETWORK")
    except Exception as exc:
        raise ApiError("请求失败：%s" % (exc,), "NETWORK")
    try:
        return json.loads(raw)
    except Exception:
        raise ApiError("返回不是 JSON（可能被拦截）", "BAD_RESPONSE")


def lookup_ip(query, api_key=None):
    query = (query or "").strip()
    if api_key:
        url = API + "/" + ("?ip=" + urllib.parse.quote(query) if query else "")
        return norm_keyed(http_json(url, api_key))
    if not query:
        return norm_keyless(http_json(HOST + "/json"))
    if not is_ip(query):
        raise ApiError("不是合法 IP：%s" % query, "INVALID_IP")
    return norm_keyless(http_json(HOST + "/" + urllib.parse.quote(query) + "/json"))


def lookup_dns(query, api_key=None):
    query = (query or "").strip()
    if not query:
        raise ApiError("DNS 查询需要一个域名或 IP", "INVALID_QUERY")
    if api_key:
        return http_json(API + "/dns?q=" + urllib.parse.quote(query), api_key)
    return http_json(HOST + "/dns/" + urllib.parse.quote(query) + ".json")


def lookup_bulk(queries, api_key=None):
    """批量查询。带 key 走 /api/bulk（一次最多 10 个）；免 key 逐个查。
    返回 [(ip, info_or_None, error_or_None), ...]。"""
    ips = []
    seen = set()
    for q in queries:
        q = (q or "").strip()
        if q and q not in seen:
            seen.add(q)
            ips.append(q)
    if not ips:
        raise ApiError("没有可查询的 IP", "NO_IPS")
    if len(ips) > 10:
        raise ApiError("一次最多 10 个 IP（当前 %d 个）" % len(ips), "TOO_MANY")

    results = []
    if api_key:
        body = json.dumps({"ips": ips}).encode("utf-8")
        req = urllib.request.Request(API + "/bulk", data=body, method="POST",
                                     headers={"User-Agent": UA, "Accept": "application/json",
                                              "Content-Type": "application/json",
                                              "X-API-Key": api_key})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
            data = json.loads(raw)
            by_ip = data.get("results") or {}
            for ip in ips:
                item = by_ip.get(ip) or {}
                if item.get("error"):
                    results.append((ip, None, item["error"].get("message") or item["error"].get("code")))
                else:
                    results.append((ip, norm_keyed(item), None))
            return results
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                err = json.loads(raw).get("error") or json.loads(raw)
                raise ApiError(err.get("message") or str(exc.code), err.get("code", ""))
            except ApiError:
                raise
            except Exception:
                raise ApiError("HTTP %s" % exc.code, "HTTP_%s" % exc.code)
        except urllib.error.URLError as exc:
            raise ApiError("网络不通：%s" % (exc.reason,), "NETWORK")

    # 免 key：逐个查，逐个归一化
    for ip in ips:
        try:
            results.append((ip, lookup_ip(ip, None), None))
        except ApiError as exc:
            results.append((ip, None, str(exc)))
    return results
