import base64
import hashlib
import io
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from dkly_ip import updater
from dkly_ip.updater import (
    UpdateCancelled,
    UpdateDestinationError,
    UpdateError,
    check_for_update,
    download_release_asset,
    is_newer_version,
    parse_version,
)

ASSET = updater.RELEASES_PAGE + "/download/v2.7.0/PureIP.exe"
SUMS = ASSET.rsplit("/", 1)[0] + "/SHA256SUMS.txt"


def _exe():
    header = bytearray(128)
    header[:2] = b"MZ"
    header[60:64] = (64).to_bytes(4, "little")
    header[64:68] = b"PE\0\0"
    return bytes(header) + b"example payload" * 6000


def _checksum(data):
    return (hashlib.sha256(data).hexdigest() + "  PureIP.exe\n").encode("ascii")


def _http_error(url, code):
    return urllib.error.HTTPError(url, code, "fixture error", {}, io.BytesIO())


class _FakeResponse:
    def __init__(self, payload, headers=None, url=ASSET):
        self._buf = io.BytesIO(payload)
        self.headers = headers or {}
        self.url = url

    def read(self, n=-1):
        return self._buf.read(n)

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        network = patch("urllib.request.urlopen", side_effect=AssertionError("Tests must mock update requests"))
        network.start()
        self.addCleanup(network.stop)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.folder = Path(root.name)
        self.dest = self.folder / "PureIP.exe"

    def test_parse_and_compare_versions(self):
        self.assertEqual(parse_version("v2.6.0"), (2, 6, 0))
        self.assertEqual(parse_version("2.5.10"), (2, 5, 10))
        self.assertTrue(is_newer_version("v2.6.0", "2.5.0"))
        self.assertTrue(is_newer_version("2.10.0", "2.9.9"))
        self.assertFalse(is_newer_version("v2.5.0", "2.5.0"))
        self.assertFalse(is_newer_version("2.4.9", "2.5.0"))

    def test_check_for_update_detects_new_release(self):
        payload = json.dumps({
            "tag_name": "v2.7.0",
            "html_url": "https://example.invalid/elsewhere",
            "body": "新增自动更新检测与分组设置页",
            "published_at": "2026-12-10T00:00:00Z",
            "assets": [
                {"name": "PureIP.exe", "browser_download_url": "https://example.invalid/PureIP.exe"},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://example.invalid/SHA256SUMS.txt"},
            ],
        }).encode("utf-8")
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            info = check_for_update("2.5.0")
        self.assertTrue(info["has_update"])
        self.assertEqual(info["latest"], "2.7.0")
        self.assertEqual(info["download_url"], ASSET)
        self.assertEqual(info["html_url"], updater.RELEASES_PAGE + "/tag/v2.7.0")
        self.assertTrue(info["checksum_required"])
        self.assertIn("自动更新", info["notes"])

    def test_check_for_update_recovers_from_api_rate_limit_and_bad_json(self):
        page = updater.RELEASES_PAGE + "/tag/v2.7.0"
        for failure in (_http_error(updater.RELEASE_API, 403), _FakeResponse(b"invalid JSON")):
            with self.subTest(failure=failure), patch("urllib.request.urlopen", side_effect=[
                failure, _FakeResponse(b"not parsed", url=page)
            ]) as net:
                info = check_for_update("2.6.0", timeout=2)
                self.assertTrue(info["has_update"])
                self.assertEqual(info["download_url"], ASSET)
                self.assertEqual(info["notes"], "")
                self.assertEqual([call.args[0].full_url for call in net.call_args_list],
                                 [updater.RELEASE_API, updater.RELEASES_PAGE + "/latest"])
                self.assertTrue(all(call.kwargs["timeout"] == 2 for call in net.call_args_list))

    def test_invalid_fallback_redirect_is_rejected(self):
        for url in ("https://github.com/other/project/releases/tag/v2.7.0",
                    updater.RELEASES_PAGE + "/tag/v2.7.0-beta",
                    updater.RELEASES_PAGE + "/latest"):
            with self.subTest(url=url), patch("urllib.request.urlopen", side_effect=[
                _http_error(updater.RELEASE_API, 403), _FakeResponse(b"", url=url)
            ]):
                with self.assertRaisesRegex(UpdateError, "有效正式版本"):
                    check_for_update()

    def test_download_release_asset_atomic_write_and_progress(self):
        data = _exe()
        progress = []
        self.dest.write_bytes(b"old")
        asset = _FakeResponse(data, headers={"Content-Length": str(len(data))},
                              url="https://release-assets.githubusercontent.com/asset?signature=dummy")
        sums = _FakeResponse(_checksum(data), url=SUMS)
        with patch("urllib.request.urlopen", side_effect=[asset, sums]) as net:
            saved = download_release_asset(ASSET, str(self.dest), progress_cb=lambda d, t: progress.append((d, t)))
        self.assertEqual(saved, str(self.dest))
        self.assertEqual([call.args[0].full_url for call in net.call_args_list], [ASSET, SUMS])
        self.assertEqual(self.dest.read_bytes(), data)
        self.assertEqual(progress[-1], (len(data), len(data)))
        self.assertEqual(list(self.folder.iterdir()), [self.dest])

    def test_checksum_mismatch_and_invalid_manifests_leave_original_intact(self):
        self.dest.write_bytes(b"old program")
        data = _exe()
        for manifest, error in (
            (_checksum(b"different"), "SHA-256 校验失败"),
            (b"invalid manifest\n", "缺少唯一有效"),
            (_checksum(data) * 2, "缺少唯一有效"),
        ):
            with self.subTest(error=error), patch("urllib.request.urlopen", side_effect=[
                _FakeResponse(data), _FakeResponse(manifest, url=SUMS)
            ]):
                with self.assertRaisesRegex(UpdateError, error):
                    download_release_asset(ASSET, self.dest)
                self.assertEqual(self.dest.read_bytes(), b"old program")
                self.assertEqual(list(self.folder.iterdir()), [self.dest])

    def test_empty_invalid_pe_and_partial_download_are_rejected_before_checksum(self):
        samples = ((b"", {}, "为空"), (b"<html>", {}, "PE 文件头"),
                   (b"MZ" + b"\0" * 100, {}, "PE 文件头"),
                   (_exe(), {"Content-Length": str(len(_exe()) + 5)}, "长度不完整"))
        for content, headers, error in samples:
            with self.subTest(error=error), patch("urllib.request.urlopen",
                                                  return_value=_FakeResponse(content, headers)) as net:
                with self.assertRaisesRegex(UpdateError, error):
                    download_release_asset(ASSET, self.dest)
                net.assert_called_once()
                self.assertEqual(list(self.folder.iterdir()), [])

    def test_legacy_release_missing_manifest_is_optional_but_new_release_fails_closed(self):
        data = _exe()
        old_asset = ASSET.replace("v2.7.0", "v2.6.0")
        for download, allow in ((ASSET, False), (old_asset, True)):
            self.dest.write_bytes(b"old")
            manifest = download.rsplit("/", 1)[0] + "/SHA256SUMS.txt"
            with self.subTest(download=download), patch("urllib.request.urlopen", side_effect=[
                _FakeResponse(data, url=download), _http_error(manifest, 404)
            ]):
                if allow:
                    download_release_asset(download, self.dest)
                    self.assertEqual(self.dest.read_bytes(), data)
                else:
                    with self.assertRaisesRegex(UpdateError, "SHA256SUMS.txt"):
                        download_release_asset(download, self.dest)
                    self.assertEqual(self.dest.read_bytes(), b"old")
            self.assertEqual(list(self.folder.iterdir()), [self.dest])

    def test_midstream_and_checksum_phase_cancellation_clean_temporary_files(self):
        self.dest.write_bytes(b"old")
        data = _exe()
        for during_checksum in (False, True):
            cancel = threading.Event()

            def on_progress(downloaded, total):
                if not during_checksum:
                    cancel.set()

            def response(req, **kwargs):
                if req.full_url == SUMS:
                    cancel.set()
                    return _FakeResponse(_checksum(data), url=SUMS)
                return _FakeResponse(data)

            with self.subTest(during_checksum=during_checksum), patch("urllib.request.urlopen", side_effect=response):
                with self.assertRaisesRegex(UpdateCancelled, "已取消"):
                    download_release_asset(ASSET, self.dest, cancel_event=cancel, progress_cb=on_progress)
                self.assertEqual(self.dest.read_bytes(), b"old")
                self.assertEqual(list(self.folder.iterdir()), [self.dest])
        with patch("urllib.request.urlopen") as net:
            with self.assertRaises(UpdateCancelled):
                download_release_asset(ASSET, self.dest, cancel_event=cancel)
            net.assert_not_called()

    def test_unofficial_asset_and_redirect_never_write_to_destination(self):
        with self.assertRaisesRegex(UpdateError, "官方下载地址"):
            download_release_asset("https://example.invalid/PureIP.exe", self.dest)
        with patch("urllib.request.urlopen", return_value=_FakeResponse(_exe(), url="http://github.com/PureIP.exe")):
            with self.assertRaisesRegex(UpdateError, "重定向地址"):
                download_release_asset(ASSET, self.dest)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_staging_directory_permission_and_error_cleanup(self):
        with patch.object(updater.tempfile, "NamedTemporaryFile", side_effect=PermissionError):
            with self.assertRaisesRegex(UpdateDestinationError, "不可写"):
                updater.stage_release_asset(ASSET, self.dest)
        with patch.object(updater, "download_release_asset", side_effect=UpdateCancelled("cancelled")):
            with self.assertRaises(UpdateCancelled):
                updater.stage_release_asset(ASSET, self.dest)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_windows_helper_embeds_literal_paths_and_waits_before_replacing(self):
        target = r"C:\中文路径\[a]'$(throw 'injected');&!\PureIP.exe"
        staged = target + ".new"
        script = updater.build_update_script(target, staged, 873)
        encoded = re.findall(r"FromBase64String\('([^']+)'\)", script)
        self.assertEqual([base64.b64decode(s).decode("utf8") for s in encoded], [target, staged])
        self.assertNotIn("injected", script)
        self.assertIn("Get-Process -Id 873", script)
        self.assertLess(script.index("WaitForExit"), script.index("::Replace($staged, $target, $backup)"))
        self.assertIn("PYINSTALLER_RESET_ENVIRONMENT", script)
        cleanup = script.split("} finally {", 1)[1]
        self.assertIn("if ($started)", cleanup)
        self.assertLess(cleanup.index("[IO.File]::Delete($backup)"), cleanup.index("Start-Sleep"))
        self.assertLess(cleanup.index("Start-Sleep"), cleanup.index("Remove-Item -LiteralPath $script"))
        self.assertIn("Remove-Item -LiteralPath $script", script)
        with self.assertRaises(ValueError):
            updater.build_update_script(target, staged, "873; throw 'injected'")

    def test_startup_cleans_only_orphaned_update_backups(self):
        self.dest.write_bytes(_exe())
        orphan = self.folder / "pureip-update-a1b2c3d_.exe.new.bak"
        rollback = self.folder / "pureip-update-b1c2d3e4.exe.new.bak"
        staged = rollback.with_suffix("")
        unrelated = self.folder / "PureIP.exe.bak"
        for path in (orphan, rollback, staged, unrelated):
            path.write_bytes(_exe())
        directory = self.folder / "pureip-update-g1h2i3j4.exe.new.bak"
        directory.mkdir()

        updater.cleanup_update_backups(self.dest)

        self.assertEqual(set(self.folder.iterdir()), {self.dest, rollback, staged, unrelated, directory})

    def test_startup_waits_for_old_helper_and_retries_locked_backup(self):
        self.dest.write_bytes(_exe())
        backup = self.folder / "pureip-update-abcdefgh.exe.new.bak"
        helper = self.folder / "pureip-update-bcdefghi.ps1"
        backup.write_bytes(_exe())
        helper.write_text("fixture")
        real_unlink = os.unlink
        sleeps = []

        def wait(delay):
            sleeps.append(delay)
            if len(sleeps) == 1:
                real_unlink(helper)

        def unlink(path):
            if len(sleeps) == 1:
                raise PermissionError("backup locked by exiting bootloader")
            real_unlink(path)

        with patch.object(updater.time, "sleep", side_effect=wait), \
                patch.object(updater.os, "unlink", side_effect=unlink) as remove:
            updater.cleanup_update_backups(self.dest)
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(remove.call_count, 2)
        self.assertEqual(list(self.folder.iterdir()), [self.dest])

    def test_startup_preserves_backup_when_update_failed_or_target_is_missing(self):
        backup = self.folder / "pureip-update-abcdefgh.exe.new.bak"
        backup.write_bytes(_exe())
        updater.cleanup_update_backups(self.dest)
        self.assertTrue(backup.is_file())
        self.dest.write_bytes(_exe())
        log = self.folder / "PureIP-update-error.log"
        log.write_text("rollback failed")
        updater.cleanup_update_backups(self.dest)
        self.assertTrue(backup.is_file())

    def test_windows_helper_starts_hidden_or_cleans_script_on_launch_error(self):
        staged = self.folder / "pureip-update-fixture.exe.new"
        staged.write_bytes(_exe())
        self.dest.write_bytes(b"old")
        with patch.object(updater.sys, "platform", "win32"), \
                patch.object(updater.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                patch.object(updater.subprocess, "Popen") as popen:
            updater.launch_windows_update(self.dest, str(staged))
            args = popen.call_args.kwargs
            script = Path(args["env"]["PUREIP_UPDATE_SCRIPT"])
            self.assertEqual(args["creationflags"], 0x08000000)
            self.assertEqual(args["cwd"], str(self.folder))
            self.assertTrue(script.is_file())
            script.unlink()
            popen.side_effect = OSError("mock launch error")
            with self.assertRaisesRegex(UpdateError, "无法启动更新助手"):
                updater.launch_windows_update(self.dest, str(staged))
        self.assertEqual(set(self.folder.iterdir()), {self.dest, staged})
        self.assertEqual(self.dest.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
