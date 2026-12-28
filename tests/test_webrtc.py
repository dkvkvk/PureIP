"""本地 WebRTC 页的离线隐私约束与模拟浏览器行为。"""

import shutil
import subprocess
import unittest
from pathlib import Path


PAGE = Path(__file__).resolve().parents[1] / "assets" / "webrtc.html"


class WebRtcPageTests(unittest.TestCase):
    def test_static_page_does_not_use_external_services_or_persist_candidates(self):
        page = PAGE.read_text(encoding="utf-8")
        self.assertIn("default-src 'none'", page)
        self.assertIn("connect-src 'none'", page)
        self.assertIn("iceServers: []", page)
        for text in ("http://", "https://", "stun:", "turn:", "getUserMedia", "localStorage",
                     "sessionStorage", "sendBeacon", "fetch(", "XMLHttpRequest", "WebSocket("):
            self.assertNotIn(text, page)
        self.assertIn("无法排除公网出口泄漏", page)

    @unittest.skipUnless(shutil.which("node"), "可选的浏览器脚本测试需要 Node.js")
    def test_offline_browser_candidates_and_timeout(self):
        subprocess.run([shutil.which("node"), str(Path(__file__).with_name("webrtc_offline.js")), str(PAGE)],
                       timeout=10, check=True)
