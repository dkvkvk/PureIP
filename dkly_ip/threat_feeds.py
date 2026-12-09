"""有界内存情报库。请求地址固定，匹配目标始终留在本机。"""

import http.client
import ipaddress
import time
import urllib.error
import urllib.request
from threading import Lock

from .api import UA, _ssl_context


class TextFeed:
    def __init__(self, url, parse, empty, ttl, timeout):
        self.url = url
        self.parse = parse
        self.empty = empty
        self.ttl = ttl
        self.timeout = timeout
        self._value = empty
        self._fresh_until = 0.0
        self._retry_at = 0.0
        self._refreshing = Lock()

    def get(self):
        now = time.monotonic()
        if now < self._fresh_until:
            return self._value
        if now < self._retry_at or not self._refreshing.acquire(blocking=False):
            return self.empty
        try:
            now = time.monotonic()
            if now < self._fresh_until:
                return self._value
            request = urllib.request.Request(self.url, headers={"User-Agent": UA, "Accept": "text/plain"})
            limit = 4 * 1024 * 1024
            with urllib.request.urlopen(request, timeout=self.timeout, context=_ssl_context()) as resp:
                contents = resp.read(limit + 1)
            if len(contents) > limit:
                raise ValueError("feed too large")
            value = self.parse(contents.decode("utf-8-sig", "strict").splitlines())
            if value == self.empty:
                raise ValueError("empty feed")
            self._value = value
            self._fresh_until = time.monotonic() + self.ttl
            return value
        except urllib.error.HTTPError as exc:
            exc.close()
        except (ValueError, OSError, http.client.HTTPException):
            pass
        finally:
            if time.monotonic() >= self._fresh_until:
                self._retry_at = time.monotonic() + 60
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
