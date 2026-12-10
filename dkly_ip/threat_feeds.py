"""有界内存情报库。请求地址固定，匹配目标始终留在本机。"""

import http.client
import ipaddress
import urllib.error
import urllib.request
from threading import Lock

from .cache import TTLCache
from .net import USER_AGENT as UA, get_ssl_context as _ssl_context, read_bounded


class TextFeed:
    def __init__(self, url, parse, empty, ttl, timeout):
        self.url = url
        self.parse = parse
        self.empty = empty
        self.timeout = timeout
        self._cache = TTLCache(1, ttl)
        self._refreshing = Lock()

    def get(self):
        value = self._cache.get("feed")
        if value is not None:
            return value
        if not self._refreshing.acquire(blocking=False):
            return self.empty
        try:
            value = self._cache.get("feed")
            if value is not None:
                return value
            request = urllib.request.Request(self.url, headers={"User-Agent": UA, "Accept": "text/plain"})
            limit = 4 * 1024 * 1024
            with urllib.request.urlopen(request, timeout=self.timeout, context=_ssl_context()) as resp:
                contents = read_bounded(resp, limit)
            value = self.parse(contents.decode("utf-8-sig", "strict").splitlines())
            if value == self.empty:
                raise ValueError("empty feed")
            self._cache.set("feed", value)
        except urllib.error.HTTPError as exc:
            exc.close()
        except (ValueError, OSError, http.client.HTTPException):
            pass
        else:
            return value
        finally:
            if self._cache.get("feed") is None:
                self._cache.set("feed", self.empty, ttl=60)
            self._refreshing.release()
        return self.empty


def parse_tor_exits(lines):
    addresses = set()
    for line in lines:
        try:
            addresses.add(str(ipaddress.ip_address(line.strip())))
        except ValueError:
            continue
    return frozenset(addresses)


_TOR = TextFeed("https://check.torproject.org/torbulkexitlist", parse_tor_exits, frozenset(), 21600, 4)


def get_tor_exits():
    return _TOR.get()


TOR_SOURCE = "Tor官方出口库"


def tor_match(ip, addresses):
    try:
        return str(ipaddress.ip_address(ip)) in addresses
    except ValueError:
        return False


def mark_tor(info):
    sec = info.get("sec") or {}
    if info.get("tor_official"):
        return info
    return dict(info, tor_official=True, tor_prior=sec.get("tor"), sec=dict(sec, tor=True))
