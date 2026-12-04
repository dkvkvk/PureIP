import ipaddress
import re
from typing import Optional
from urllib.parse import urlsplit


_IP_TOKEN = re.compile(
    r"(?<![\w.:])(?:(?![0-9A-Fa-f]+:)\w+:)?"
    r"(?P<address>[0-9A-Fa-f:][0-9A-Fa-f:.]*)(?![\w.:])"
)


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except Exception:
        return False


def looks_like_host(text):
    if not text or len(text) > 253:
        return False
    if " " in text or "/" in text:
        return False
    return "." in text or text == "localhost"


def clipboard_candidate(text) -> Optional[str]:
    """从剪贴板的第一个词取出 IP 或域名，也支持 URL 中的主机名。"""
    words = text.split(maxsplit=1)
    if not words:
        return None
    candidate = words[0]
    if "://" in candidate or candidate.startswith("//"):
        try:
            candidate = urlsplit(candidate).hostname or ""
        except ValueError:
            return None
    return candidate if is_ip(candidate) or looks_like_host(candidate) else None


def parse_bulk_input(text):
    """按输入顺序去重，分别返回合法 IP 与非法项。"""
    parts = dict.fromkeys(re.split(r"[\s,;]+", text.strip()))
    valid, invalid = [], []
    for part in parts:
        if part:
            (valid if is_ip(part) else invalid).append(part)
    return valid, invalid


def extract_ips(text) -> list:
    """从文本里提取合法 IP，保留每个地址第一次出现的写法。"""
    addresses = {}
    for match in _IP_TOKEN.finditer(text):
        token = match["address"].rstrip(".")
        if "." in token and token.count(":") == 1:
            host, port = token.split(":")
            if port.isascii() and port.isdecimal():
                token = host
        if "." not in token and ":" not in token:
            continue
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        addresses.setdefault(address, token)
    return list(addresses.values())
