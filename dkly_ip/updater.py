"""通过 GitHub Releases 检测 PureIP 新版本并支持安全流式下载。"""

import json
import os
import re
import ssl
import tempfile
import urllib.error
import urllib.request
from contextlib import suppress

from . import __version__

GITHUB_REPO = "dkvkvk/dkly-ip-terminal"
RELEASE_API = "https://api.github.com/repos/%s/releases/latest" % GITHUB_REPO
RELEASES_PAGE = "https://github.com/%s/releases" % GITHUB_REPO
DEFAULT_ASSET_NAME = "PureIP.exe"
USER_AGENT = "PureIP/%s" % __version__


class UpdateError(Exception):
    """检测或下载更新失败时抛出。"""


def _ssl_context():
    ctx = ssl.create_default_context()
    ctx.options |= getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
    return ctx


def parse_version(text) -> tuple:
    """将 'v2.6.0' / '2.6.0-beta.1' 解析为可比较的数字元组。"""
    nums = [int(n) for n in re.findall(r"\d+", str(text or ""))]
    return tuple(nums[:4]) if nums else (0,)


def is_newer_version(latest, current=__version__) -> bool:
    """判断 latest 是否严格高于 current。"""
    a = list(parse_version(latest))
    b = list(parse_version(current))
    size = max(len(a), len(b))
    a.extend([0] * (size - len(a)))
    b.extend([0] * (size - len(b)))
    return tuple(a) > tuple(b)


def _pick_asset_url(assets):
    if not isinstance(assets, list):
        return ""
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        url = str(item.get("browser_download_url") or "")
        if name.lower() == DEFAULT_ASSET_NAME.lower() and url:
            return url
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        url = str(item.get("browser_download_url") or "")
        if name.lower().endswith(".exe") and url:
            return url
    return ""


def check_for_update(current_version=__version__, *, timeout=6) -> dict:
    """向 GitHub Releases 查询最新版本信息。"""
    req = urllib.request.Request(
        RELEASE_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise UpdateError("GitHub API 触发限流，请稍后再试")
        raise UpdateError("检查更新失败（HTTP %d）" % exc.code)
    except (urllib.error.URLError, ssl.SSLError, OSError, TimeoutError) as exc:
        raise UpdateError("无法连接更新服务器：%s" % exc)

    try:
        data = json.loads(raw)
    except ValueError:
        raise UpdateError("更新服务器返回了无效数据")
    if not isinstance(data, dict) or not data.get("tag_name"):
        raise UpdateError("未获取到有效版本号")

    tag = str(data.get("tag_name") or "").strip()
    latest = tag.lstrip("vV")
    html_url = str(data.get("html_url") or RELEASES_PAGE).strip()
    download_url = _pick_asset_url(data.get("assets")) or html_url
    notes = str(data.get("body") or "").strip()
    published_at = str(data.get("published_at") or "").strip()
    return {
        "current": str(current_version),
        "latest": latest,
        "tag": tag,
        "has_update": is_newer_version(latest, current_version),
        "html_url": html_url,
        "download_url": download_url,
        "notes": notes,
        "published_at": published_at,
    }


def download_release_asset(url, dest_path, *, progress_cb=None, timeout=20) -> str:
    """流式下载新版安装包到临时文件并原子替换目标路径。"""
    if not url or not str(url).startswith(("https://", "http://")):
        raise UpdateError("无效的下载地址")
    dest_dir = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(dest_dir, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp_path = None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            total_hdr = resp.headers.get("Content-Length")
            total = int(total_hdr) if total_hdr and total_hdr.isdigit() else 0
            downloaded = 0
            with tempfile.NamedTemporaryFile(
                dir=dest_dir, prefix="pureip-update-", suffix=".tmp", delete=False
            ) as fh:
                tmp_path = fh.name
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    fh.write(chunk)
                    downloaded += len(chunk)
                    if progress_cb is not None:
                        try:
                            progress_cb(downloaded, total)
                        except Exception:
                            pass
        os.replace(tmp_path, dest_path)
        tmp_path = None
        return dest_path
    except (urllib.error.URLError, ssl.SSLError, OSError, TimeoutError) as exc:
        raise UpdateError("下载更新失败：%s" % exc)
    finally:
        if tmp_path is not None:
            with suppress(OSError):
                os.unlink(tmp_path)
