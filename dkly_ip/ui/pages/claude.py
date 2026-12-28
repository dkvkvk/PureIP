"""单窗口内的 Claude 访问前检查。"""

import tkinter as tk
from pathlib import Path

from ...claude_check import LABELS, ROUTING_NOTE, SCOPE, WEB_URL, run_claude_check
from ...status import STATUS_BUSY, STATUS_IDLE, STATUS_WARN
from ..widgets import button, make_scrollable, resolve_asset_path, run_background
from .base import Page, adaptive_wrap, section_card


class ClaudeTab(Page):
    def __init__(self, app, parent):
        super().__init__(app, parent)
        self._expiry = None
        p = app.palette
        top = tk.Frame(self.frame, bg=p["bg"])
        top.pack(fill="x", pady=(0, 5))
        self.run_btn = button(top, "重新检查", self.run, bg=p["accent"], fg=p["accent_fg"],
                              hover_bg=p["accent_hover"], font=app.f_ui_b, padx=10, pady=4)
        self.run_btn.pack(side="right")
        self.copy_btn = button(top, "复制摘要", self.copy_report, bg=p["card2"], fg=p["fg"],
                               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=4)
        self.copy_btn.pack(side="right", padx=(0, 6))
        tk.Label(top, text="Claude 安全访问", bg=p["bg"], fg=p["fg"], font=app.f_ui_b).pack(side="left")
        self.stamp = tk.Label(top, bg=p["bg"], fg=p["muted"], font=app.f_tiny, anchor="w")
        self.stamp.pack(side="left", padx=6)

        banner = tk.Frame(self.frame, bg=p["card"])
        banner.pack(fill="x", pady=(0, 6))
        self.stripe = tk.Frame(banner, width=3, bg=p["accent"])
        self.stripe.pack(side="left", fill="y")
        self.open_btn = button(banner, "打开 Claude", self.open_web, bg=p["accent_soft"], fg=p["accent"],
                               hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=5)
        self.open_btn.pack(side="right", padx=(0, 10))
        intro = tk.Frame(banner, bg=p["card"])
        intro.pack(side="left", fill="x", expand=True, padx=10, pady=6)
        self.headline = self._label(intro, app.f_ui_b, p["fg"])
        self.advice = self._label(intro, app.f_ui_s, p["muted"])

        bottom = tk.Frame(self.frame, bg=p["bg"])
        bottom.pack(side="bottom", fill="x", pady=(6, 0))
        self.rtc_btn = button(bottom, "WebRTC 自检", self.open_webrtc, bg=p["card2"], fg=p["fg"],
                              hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=4)
        self.rtc_btn.pack(side="right", padx=(8, 0))
        self._label(bottom, app.f_ui_s, p["muted"]).configure(text=SCOPE)

        outer, self.canvas, content = make_scrollable(self.frame, p["bg"])
        outer.pack(fill="both", expand=True)
        self.rows = {}
        box = section_card(content, p)
        for key, title in LABELS.items():
            if key == "exit":
                tk.Frame(box, height=1, bg=p["divider"]).pack(fill="x", pady=5)
            row = tk.Frame(box, bg=p["card"])
            row.pack(fill="x", pady=1)
            dot = tk.Label(row, text="●", font=app.f_tiny, bg=p["card"], fg=p["dim"])
            dot.pack(side="left", anchor="n")
            tk.Label(row, text=title, width=10, bg=p["card"], fg=p["muted"],
                     font=app.f_ui_s, anchor="w").pack(side="left", anchor="n", padx=(5, 0))
            self.rows[key] = dot, self._label(row, app.f_ui_s, p["fg"])
        self._label(content, app.f_ui_s, p["muted"]).configure(
            text=ROUTING_NOTE + "检查不会登录或调用模型。出口由 ipwho.is 估算，DNS 仅读取配置。"
                 "WebRTC 自检会在默认浏览器打开本地页面，结果仅在浏览器显示。")

    @staticmethod
    def _label(parent, font, color):
        label = tk.Label(parent, font=font, bg=parent.cget("bg"), fg=color, anchor="w", justify="left")
        adaptive_wrap(label).pack(fill="x")
        return label

    def on_show(self):
        report = self.app._claude_report
        if not self.app._claude_running and (report is None or not report.fresh()):
            self.run()
        else:
            self._render()

    def _cancel_expiry(self):
        if self._expiry is not None:
            self.frame.after_cancel(self._expiry)
            self._expiry = None

    def on_destroy(self):
        self._cancel_expiry()

    def _render(self):
        self._cancel_expiry()
        app = self.app
        p = app.palette
        busy, report = app._claude_running, app._claude_report
        self.run_btn.configure(text="检查中…" if busy else "重新检查", state="disabled" if busy else "normal")
        self.copy_btn.configure(state="normal" if report else "disabled")
        self.open_btn.configure(state="normal" if report and report.can_open_web() else "disabled")
        self.stamp.configure(text=report.checked_at[-8:] if report else "")
        if busy:
            level, title = STATUS_BUSY, "正在检查访问环境…"
            advice = "无需账号或密钥，预计 5 秒内完成。"
        elif report is None:
            level, title, advice = STATUS_WARN, "检查未完成", "请确认网络后点击「重新检查」。"
        elif not report.fresh():
            level, title, advice = STATUS_IDLE, "上次检查已过期", "网络状况可能变化，请重新检查后再打开。"
        else:
            level, title, advice = report.status, report.headline, report.advice
            remaining = max(1, int(report.remaining() * 1000) + 1)
            self._expiry = self.frame.after(remaining, self._render)
        self.stripe.configure(bg=app._strip_color(level))
        self.headline.configure(text=title, fg=app._level_color(level))
        self.advice.configure(text=advice)
        for key, (dot, label) in self.rows.items():
            item = report.checks[key] if report else None
            color = app._level_color(item.status if item else level)
            dot.configure(fg=color)
            label.configure(text=item.detail if item else ("检查中…" if busy else "未完成"),
                            fg=color if item and item.status != STATUS_IDLE else p["muted"])

    def run(self):
        app = self.app
        if app._claude_running:
            return
        app._claude_running = True
        app._claude_report = None
        previous = app._claude_last_ip
        self.canvas.yview_moveto(0)
        self._render()

        def done(report, error):
            app._claude_running = False
            if error is None and report:
                app._claude_report = report
                if report.address:
                    app._claude_last_ip = report.address
            current = app._tabs.get("claude")
            if current is not None:
                current._render()

        # 换肤会重建标签，任务由主窗口持有，完成时只刷新当前实例。
        run_background(app.root, app.root, lambda: run_claude_check(previous), done)

    def copy_report(self):
        if self.app._claude_report:
            self.app._clipboard(self.app._claude_report.summary())

    def open_web(self):
        report = self.app._claude_report
        if report and report.can_open_web():
            self.app._open_url(WEB_URL)
        else:
            self._render()

    def open_webrtc(self):
        path = resolve_asset_path("webrtc.html")
        if path:
            self.app._open_url(Path(path).as_uri())
        else:
            self.app.set_status("本地 WebRTC 自检页缺失", self.app.palette["warn_fg"])
