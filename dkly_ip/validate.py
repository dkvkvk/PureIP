import ipaddress
import re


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


def parse_bulk_input(text):
    """按输入顺序去重，分别返回合法 IP 与非法项。"""
    parts = dict.fromkeys(re.split(r"[\s,;]+", text.strip()))
    valid, invalid = [], []
    for part in parts:
        if part:
            (valid if is_ip(part) else invalid).append(part)
    return valid, invalid
