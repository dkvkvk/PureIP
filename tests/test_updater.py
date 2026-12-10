import io
import json
import os
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from dkly_ip.updater import (
    UpdateError,
    check_for_update,
    download_release_asset,
    is_newer_version,
    parse_version,
)


class _FakeResponse:
    def __init__(self, payload, headers=None):
        self._buf = io.BytesIO(payload)
        self.headers = headers or {}

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class UpdaterTests(unittest.TestCase):
    def test_parse_and_compare_versions(self):
        self.assertEqual(parse_version("v2.6.0"), (2, 6, 0))
        self.assertEqual(parse_version("2.5.10"), (2, 5, 10))
        self.assertTrue(is_newer_version("v2.6.0", "2.5.0"))
        self.assertTrue(is_newer_version("2.10.0", "2.9.9"))
        self.assertFalse(is_newer_version("v2.5.0", "2.5.0"))
        self.assertFalse(is_newer_version("2.4.9", "2.5.0"))

    def test_check_for_update_detects_new_release(self):
        payload = json.dumps({
            "tag_name": "v2.6.0",
            "html_url": "https://github.com/dkvkvk/dkly-ip-terminal/releases/tag/v2.6.0",
            "body": "新增自动更新检测与分组设置页",
            "published_at": "2026-12-10T00:00:00Z",
            "assets": [
                {"name": "PureIP.exe", "browser_download_url": "https://example.invalid/PureIP.exe"},
            ],
        }).encode("utf-8")
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            info = check_for_update("2.5.0")
        self.assertTrue(info["has_update"])
        self.assertEqual(info["latest"], "2.6.0")
        self.assertEqual(info["download_url"], "https://example.invalid/PureIP.exe")
        self.assertIn("自动更新", info["notes"])

    def test_check_for_update_handles_rate_limit(self):
        err = urllib.error.HTTPError("https://api.github.com", 403, "Forbidden", {}, None)
        with patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(UpdateError) as ctx:
                check_for_update("2.5.0")
        self.assertIn("限流", str(ctx.exception))

    def test_download_release_asset_atomic_write_and_progress(self):
        data = b"MZ" + b"\x00" * 1024
        progress = []
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "PureIP-v2.6.0.exe")
            resp = _FakeResponse(data, headers={"Content-Length": str(len(data))})
            with patch("urllib.request.urlopen", return_value=resp):
                saved = download_release_asset(
                    "https://example.invalid/PureIP.exe", dest,
                    progress_cb=lambda d, t: progress.append((d, t)),
                )
            self.assertEqual(saved, dest)
            with open(dest, "rb") as fh:
                self.assertEqual(fh.read(), data)
            self.assertEqual(progress[-1], (len(data), len(data)))


if __name__ == "__main__":
    unittest.main()
