import http.client
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .normalize import norm_keyed, norm_keyless
from .validate import is_ip


HOST = "https://ipinfo.dkly.net"
API = HOST + "/api"
UA = "PureIP/" + __version__
TIMEOUT = 12
BULK_LIMIT = 10
CACHE_TTL = 600
_CACHE = {}


def clear_cache():
    _CACHE.clear()


def _cache_get(cache_key):
    item = _CACHE.get(cache_key)
    if item is None:
        return None
    expires_at, value = item
    if time.monotonic() >= expires_at:
        _CACHE.pop(cache_key, None)
        return None
    return value


def _cache_set(cache_key, value):
    if len(_CACHE) >= 200:
        _CACHE.clear()
    _CACHE[cache_key] = (time.monotonic() + CACHE_TTL, value)


class ApiError(Exception):
    def __init__(self, message, code=""):
        super().__init__(message)
        self.code = code


def _response_error(body, message, code):
    if isinstance(body, list):
        body = body[0] if body else None
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            body = error
        message = body.get("message") or (error if isinstance(error, str) else None) or message
        code = body.get("code") or code
    elif isinstance(body, str) and body.strip():
        message = " ".join(body.split())[:160]
    return ApiError(str(message or code), str(code))


def _ssl_context():
    ctx = ssl.create_default_context()
    # OpenSSL 3（Python 3.12）在部分代理/节点非正常关闭 TLS 时会抛 UNEXPECTED_EOF_WHILE_READING
    ctx.options |= getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
    return ctx


def _is_transient_transport_error(exc) -> bool:
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return False
    if isinstance(reason, (ssl.SSLError, ConnectionResetError, ConnectionAbortedError,
                           BrokenPipeError, http.client.RemoteDisconnected)):
        return True
    text = str(reason)
    return ("EOF" in text or "UNEXPECTED_EOF" in text
            or "No such file or directory" in text)


def _request(method, url, body=None, key=None, *, timeout=None):
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if key:
        headers["X-API-Key"] = key
    encoded = None
    if body is not None:
        encoded = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=encoded, headers=headers, method=method)
    ctx = _ssl_context()
    raw = ""
    attempts = 3 if timeout is None else 1
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT if timeout is None else timeout,
                                        context=ctx) as response:
                raw = response.read().decode("utf-8", "replace")
            break
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    raw = exc.read().decode("utf-8", "replace")
                except (OSError, http.client.HTTPException):
                    raw = ""
            try:
                error = json.loads(raw)
            except ValueError:
                error = raw
            raise _response_error(error, "HTTP %s" % exc.code, "HTTP_%s" % exc.code) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, socket.timeout):
                raise ApiError("请求超时", "TIMEOUT") from exc
            if attempt + 1 < attempts and _is_transient_transport_error(exc):
                time.sleep(0.25 * (attempt + 1))
                continue
            if _is_transient_transport_error(exc):
                raise ApiError("TLS 连接被中断（代理节点不稳定，请重试或切换节点）", "NETWORK") from exc
            raise ApiError("网络不通：%s" % (exc.reason,), "NETWORK") from exc
        except socket.timeout as exc:
            raise ApiError("请求超时", "TIMEOUT") from exc
        except (OSError, http.client.HTTPException) as exc:
            if attempt + 1 < attempts and _is_transient_transport_error(exc):
                time.sleep(0.25 * (attempt + 1))
                continue
            if _is_transient_transport_error(exc):
                raise ApiError("TLS 连接被中断（代理节点不稳定，请重试或切换节点）", "NETWORK") from exc
            raise ApiError("网络不通：%s" % exc, "NETWORK") from exc

    try:
        result = json.loads(raw)
    except ValueError as exc:
        raise ApiError("返回不是 JSON（可能被拦截）", "BAD_RESPONSE") from exc
    if not isinstance(result, dict):
        raise ApiError("服务器返回的数据格式异常", "BAD_RESPONSE")
    if result.get("error"):
        raise _response_error(result, "查询失败", "API_ERROR")
    return result


def lookup_ip(query, api_key=None, *, use_cache=False, timeout=None):
    query = (query or "").strip()
    if query and not is_ip(query):
        raise ApiError("不是合法 IP：%s" % query, "INVALID_IP")
    cache_key = ("ip", query, bool(api_key)) if (use_cache and query) else None
    if cache_key is not None:
        cached = _cache_get(cache_key)
        if cached is not None:
            return dict(cached)
    if api_key:
        url = API + "/" + ("?ip=" + urllib.parse.quote(query) if query else "")
        result = _request("GET", url, key=api_key, timeout=timeout)
        if not result.get("ip"):
            raise ApiError("服务器返回的数据缺少 IP", "BAD_RESPONSE")
        normalized = norm_keyed(result)
    else:
        url = HOST + ("/" + urllib.parse.quote(query) if query else "") + "/json"
        normalized = norm_keyless(_request("GET", url, timeout=timeout))
    if cache_key is not None:
        _cache_set(cache_key, normalized)
    return normalized


def lookup_dns(query, api_key=None, *, use_cache=False):
    query = (query or "").strip()
    if not query:
        raise ApiError("DNS 查询需要一个域名或 IP", "INVALID_QUERY")
    cache_key = ("dns", query.lower(), bool(api_key)) if use_cache else None
    if cache_key is not None:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached
    if api_key:
        data = _request("GET", API + "/dns?q=" + urllib.parse.quote(query), key=api_key)
    else:
        data = _request("GET", HOST + "/dns/" + urllib.parse.quote(query) + ".json")
    if cache_key is not None:
        _cache_set(cache_key, data)
    return data


def lookup_bulk(queries, api_key=None):
    """批量查询。带 key 发送一次请求，免 key 逐个查。"""
    ips = list(dict.fromkeys(q.strip() for q in queries if q and q.strip()))
    if not ips:
        raise ApiError("没有可查询的 IP", "NO_IPS")
    if len(ips) > BULK_LIMIT:
        raise ApiError("一次最多 %d 个 IP（当前 %d 个）" % (BULK_LIMIT, len(ips)), "TOO_MANY")

    valid = []
    results = {}
    for ip in ips:
        if is_ip(ip):
            valid.append(ip)
        else:
            results[ip] = (ip, None, "不是合法 IP")
    if api_key and valid:
        data = _request("POST", API + "/bulk", body={"ips": valid}, key=api_key)
        by_ip = data.get("results")
        if not isinstance(by_ip, dict):
            raise ApiError("服务器返回的批量结果格式异常", "BAD_RESPONSE")
        for ip in valid:
            item = by_ip.get(ip)
            if not isinstance(item, dict) or not item:
                results[ip] = (ip, None, "服务器未返回该 IP 的有效结果")
            elif item.get("error"):
                err = _response_error(item, None, "API_ERROR")
                results[ip] = (ip, None, str(err))
            else:
                info = norm_keyed(item)
                info["ip"] = info["ip"] or ip
                results[ip] = (ip, info, None)
    else:
        network_error = None
        for ip in valid:
            if network_error:
                results[ip] = (ip, None, network_error)
                continue
            try:
                results[ip] = (ip, lookup_ip(ip), None)
            except ApiError as exc:
                results[ip] = (ip, None, str(exc))
                if exc.code in ("NETWORK", "TIMEOUT"):
                    network_error = str(exc)
    return [results[ip] for ip in ips]
