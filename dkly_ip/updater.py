"""通过 GitHub Releases 检测 PureIP 新版本并支持安全流式下载。"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import suppress

from . import __version__

GITHUB_REPO = "dkvkvk/PureIP"
RELEASE_API = "https://api.github.com/repos/%s/releases/latest" % GITHUB_REPO
RELEASES_PAGE = "https://github.com/%s/releases" % GITHUB_REPO
DEFAULT_ASSET_NAME = "PureIP.exe"
CHECKSUM_NAME = "SHA256SUMS.txt"
CHECKSUM_SINCE = (2, 7, 0)
USER_AGENT = "PureIP/%s" % __version__
TAG = r"v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}"
TRANSFER_ERRORS = (OSError, http.client.HTTPException)
UPDATE_BACKUP = re.compile(r"pureip-update-[a-z0-9_]{8}\.exe\.new\.bak\Z")


class UpdateError(Exception):
    """检测或下载更新失败时抛出。"""


class UpdateCancelled(UpdateError):
    """用户取消了正在进行的下载。"""


class UpdateDestinationError(UpdateError):
    """当前目录不能创建或保存更新文件。"""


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


def _release_info(tag, current, metadata=None):
    metadata = metadata or {}
    latest = tag[1:]
    return {
        "current": str(current), "latest": latest, "tag": tag,
        "has_update": is_newer_version(latest, current),
        "html_url": RELEASES_PAGE + "/tag/" + tag,
        "download_url": RELEASES_PAGE + "/download/" + tag + "/" + DEFAULT_ASSET_NAME,
        "notes": str(metadata.get("body") or "").strip(),
        "published_at": str(metadata.get("published_at") or "").strip(),
        "checksum_required": any(isinstance(asset, dict) and asset.get("name") == CHECKSUM_NAME
                                 for asset in (metadata.get("assets") or ())),
    }


def check_for_update(current_version=__version__, *, timeout=6) -> dict:
    """优先读取 GitHub API，失败时仅根据同仓库的正式 Release 重定向判断。"""
    req = urllib.request.Request(
        RELEASE_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            data = json.loads(resp.read(256 * 1024))
        if isinstance(data, dict):
            tag = data.get("tag_name")
            if isinstance(tag, str) and re.fullmatch(TAG, tag):
                return _release_info(tag, current_version, data)
    except urllib.error.HTTPError as exc:
        exc.close()
    except TRANSFER_ERRORS + (ValueError, TypeError):
        pass

    try:
        req = urllib.request.Request(RELEASES_PAGE + "/latest", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as response:
            latest_page = response.geturl()
    except urllib.error.HTTPError as exc:
        exc.close()
        raise UpdateError("无法从 GitHub 发布页检查更新（HTTP %d）" % exc.code) from exc
    except TRANSFER_ERRORS as exc:
        raise UpdateError("无法连接 GitHub API 或发布页，请检查网络后重试") from exc
    match = re.fullmatch(re.escape(RELEASES_PAGE) + r"/tag/(" + TAG + r")", latest_page)
    if not match:
        raise UpdateError("GitHub 发布页未返回本仓库的有效正式版本")
    return _release_info(match[1], current_version)


def _check_cancel(cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise UpdateCancelled("已取消下载")


def _check_asset_response(response, initial_url):
    final_url = response.geturl()
    location = urllib.parse.urlsplit(final_url)
    if (final_url != initial_url and not (
            location.scheme == "https" and location.netloc in (
                "release-assets.githubusercontent.com", "objects.githubusercontent.com"))):
        raise UpdateError("更新文件的重定向地址不受信任")


def _expected_sha256(url, timeout, required, cancel_event):
    _check_cancel(cancel_event)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as response:
            _check_asset_response(response, url)
            data = response.read(65537)
    except urllib.error.HTTPError as exc:
        exc.close()
        _check_cancel(cancel_event)
        if exc.code == 404 and not required:
            return None
        raise UpdateError("无法下载 SHA256SUMS.txt（HTTP %d），更新未保存" % exc.code) from exc
    except TRANSFER_ERRORS as exc:
        _check_cancel(cancel_event)
        raise UpdateError("无法下载 SHA256SUMS.txt，更新未保存") from exc
    _check_cancel(cancel_event)
    if len(data) > 65536:
        raise UpdateError("SHA256SUMS.txt 大小异常，更新未保存")
    try:
        lines = data.decode("utf-8-sig").splitlines()
    except UnicodeError as exc:
        raise UpdateError("SHA256SUMS.txt 编码无效，更新未保存") from exc
    pattern = re.compile(r"([a-fA-F0-9]{64})[ \t]+\*?" + re.escape(DEFAULT_ASSET_NAME))
    matches = [match[1].lower() for line in lines if (match := pattern.fullmatch(line.strip()))]
    if len(matches) != 1:
        raise UpdateError("SHA256SUMS.txt 缺少唯一有效的 PureIP.exe 校验值，更新未保存")
    return matches[0]


def _validate_pe(file, length):
    file.seek(0)
    header = file.read(64)
    if length >= 88 and header[:2] == b"MZ":
        offset = int.from_bytes(header[60:64], "little")
        if 64 <= offset <= length - 24:
            file.seek(offset)
            if file.read(4) == b"PE\0\0":
                return
    raise UpdateError("下载文件不是有效的 Windows EXE（PE 文件头校验失败）")


def download_release_asset(url, dest_path, *, progress_cb=None, timeout=10,
                           cancel_event=None, checksum_required=False) -> str:
    """流式下载新版安装包到临时文件并原子替换目标路径。"""
    _check_cancel(cancel_event)
    match = re.fullmatch(re.escape(RELEASES_PAGE) + r"/download/(" + TAG + r")/"
                         + re.escape(DEFAULT_ASSET_NAME), str(url or ""))
    if not match:
        raise UpdateError("无效的 PureIP 官方下载地址")
    dest_dir = os.path.dirname(os.path.abspath(dest_path))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp_path = None
    digest = hashlib.sha256()
    downloaded = 0
    try:
        try:
            os.makedirs(dest_dir, exist_ok=True)
            fh = tempfile.NamedTemporaryFile(dir=dest_dir, prefix="pureip-update-", suffix=".tmp", delete=False)
        except OSError as exc:
            raise UpdateDestinationError("无法写入保存目录，请选择其他位置") from exc
        tmp_path = fh.name
        with fh:
            _check_cancel(cancel_event)
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
                _check_asset_response(resp, url)
                length = resp.headers.get("Content-Length", "")
                total = int(length) if len(length) <= 18 and length.isascii() and length.isdecimal() else 0
                read = getattr(resp, "read1", resp.read)
                while True:
                    _check_cancel(cancel_event)
                    chunk = read(64 * 1024)
                    _check_cancel(cancel_event)
                    if not chunk:
                        break
                    try:
                        fh.write(chunk)
                    except OSError as exc:
                        raise UpdateDestinationError("无法写入下载文件，请选择其他位置") from exc
                    digest.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb is not None:
                        try:
                            progress_cb(downloaded, total)
                        except Exception:
                            pass
            if downloaded == 0:
                raise UpdateError("下载文件为空，更新未保存")
            if total and downloaded != total:
                raise UpdateError("下载文件长度不完整，更新未保存")
            _validate_pe(fh, downloaded)
        checksum_url = url.rsplit("/", 1)[0] + "/" + CHECKSUM_NAME
        required = checksum_required or parse_version(match[1]) >= CHECKSUM_SINCE
        expected = _expected_sha256(checksum_url, timeout, required, cancel_event)
        if expected is not None and not hmac.compare_digest(expected, digest.hexdigest()):
            raise UpdateError("SHA-256 校验失败，已丢弃下载文件，原程序未修改")
        _check_cancel(cancel_event)
        try:
            os.replace(tmp_path, dest_path)
        except OSError as exc:
            raise UpdateDestinationError("无法保存更新文件，请选择其他位置") from exc
        tmp_path = None
        return dest_path
    except urllib.error.HTTPError as exc:
        exc.close()
        _check_cancel(cancel_event)
        raise UpdateError("下载更新失败（HTTP %d）" % exc.code) from exc
    except TRANSFER_ERRORS as exc:
        _check_cancel(cancel_event)
        raise UpdateError("下载更新失败，更新未保存：%s" % exc) from exc
    finally:
        if tmp_path is not None:
            with suppress(OSError):
                os.unlink(tmp_path)


def running_executable():
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        executable = os.path.abspath(sys.executable)
        if executable.lower().endswith(".exe"):
            return executable
    return None


def discard_update_file(path):
    if path:
        with suppress(OSError):
            os.unlink(path)


def cleanup_update_backups(executable):
    """回收旧版更新助手留下的备份，保留仍可能用于回滚的文件。"""
    folder = os.path.dirname(os.path.abspath(executable))
    error_log = os.path.join(folder, "PureIP-update-error.log")
    for attempt in range(30):
        try:
            names = os.listdir(folder)
        except OSError:
            return
        backups = [name for name in names if UPDATE_BACKUP.fullmatch(name)]
        if not backups or os.path.lexists(error_log) or not os.path.isfile(executable):
            return
        # The helper's finally block removes its script after finishing any rollback.
        pending = any(name.startswith("pureip-update-") and name.endswith(".ps1") for name in names)
        if not pending:
            for name in backups:
                if name[:-4] in names:
                    continue
                path = os.path.join(folder, name)
                try:
                    if stat.S_ISREG(os.lstat(path).st_mode):
                        os.unlink(path)
                except FileNotFoundError:
                    pass
                except OSError:
                    pending = True
        if not pending or attempt == 29:
            return
        time.sleep(0.5)


def stage_release_asset(url, executable, **options):
    """在运行中的 EXE 同目录预留私有新文件，验证后返回供辅助程序接管。"""
    _check_cancel(options.get("cancel_event"))
    try:
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(executable), prefix="pureip-update-",
                                         suffix=".exe.new", delete=False) as temporary:
            staged = temporary.name
    except OSError as exc:
        raise UpdateDestinationError("当前程序目录不可写，请另存新版 EXE") from exc
    try:
        return download_release_asset(url, staged, **options)
    except BaseException:
        discard_update_file(staged)
        raise


def build_update_script(executable, staged, pid):
    """路径通过 UTF-8 Base64 作为数据传入 PowerShell，避免引号或通配符注入。"""
    if type(pid) is not int or pid <= 0:
        raise ValueError("更新需要有效的进程 ID")
    paths = (os.fsdecode(executable), os.fsdecode(staged))
    encode = [base64.b64encode(path.encode("utf-8")).decode("ascii") for path in paths]
    return r"""$ErrorActionPreference = 'Stop'
$target = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
$staged = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
$backup = $staged + '.bak'
$script = $env:PUREIP_UPDATE_SCRIPT
$installed = $false
$started = $false
$canRestart = $false
function Restart-PureIP {
    $info = [Diagnostics.ProcessStartInfo]::new($target)
    $info.UseShellExecute = $false
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($target)
    $info.EnvironmentVariables['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    $info.EnvironmentVariables.Remove('PUREIP_UPDATE_SCRIPT')
    [void][Diagnostics.Process]::Start($info)
}
try {
    $parent = Get-Process -Id %d -ErrorAction SilentlyContinue
    if ($null -ne $parent -and -not $parent.WaitForExit(60000)) {
        throw 'The running PureIP process did not exit in time.'
    }
    $canRestart = $true
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            [IO.File]::Replace($staged, $target, $backup)
            $installed = $true
            break
        } catch {
            if (-not [IO.File]::Exists($target) -and [IO.File]::Exists($backup)) {
                [IO.File]::Move($backup, $target)
            }
            if ($attempt -eq 29) { throw }
            Start-Sleep -Milliseconds 400
        }
    }
    Restart-PureIP
    $started = $true
} catch {
    $failure = $_.Exception.Message
    if ($installed -and -not $started -and [IO.File]::Exists($backup)) {
        try { [IO.File]::Replace($backup, $target, $staged) }
        catch { $failure += ' Rollback failed: ' + $_.Exception.Message + ' Backup: ' + $backup }
    }
    if ($canRestart -and [IO.File]::Exists($target) -and -not [IO.File]::Exists($backup)) {
        try { Restart-PureIP } catch { $failure += ' Restart failed: ' + $_.Exception.Message }
    }
    $log = [IO.Path]::Combine([IO.Path]::GetDirectoryName($target), 'PureIP-update-error.log')
    try { [IO.File]::WriteAllText($log, $failure) } catch {}
} finally {
    if ($started) {
        # The old PyInstaller bootloader can still hold the renamed executable.
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            try {
                [IO.File]::Delete($backup)
                break
            } catch {
                if ($attempt -lt 29) { Start-Sleep -Milliseconds 400 }
            }
        }
    }
    Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script -Force -ErrorAction SilentlyContinue
}
""" % (encode[0], encode[1], pid)


def launch_windows_update(executable, staged):
    """启动隐藏的同目录更新助手，交接成功后由调用者退出。"""
    if sys.platform != "win32":
        raise UpdateError("仅 Windows 绿色版支持原地更新")
    folder = os.path.dirname(os.path.abspath(executable))
    if (os.path.normcase(os.path.dirname(os.path.abspath(staged))) != os.path.normcase(folder)
            or not os.path.isfile(staged)
            or not os.path.basename(staged).startswith("pureip-update-")
            or not staged.endswith(".exe.new")):
        raise UpdateError("未找到已校验的同目录更新文件")
    script = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8-sig", dir=folder,
                                         prefix="pureip-update-", suffix=".ps1", delete=False) as helper:
            script = helper.name
            helper.write(build_update_script(executable, staged, os.getpid()))
        powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                  "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        subprocess.Popen(
            [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
             "& ([ScriptBlock]::Create([IO.File]::ReadAllText($env:PUREIP_UPDATE_SCRIPT)))"],
            cwd=folder, env=dict(os.environ, PUREIP_UPDATE_SCRIPT=script),
            creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        discard_update_file(script)
        raise UpdateError("无法启动更新助手，请使用「仅下载安装包」") from exc
