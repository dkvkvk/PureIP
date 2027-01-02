"""单窗口内的 Claude 访问前检查。"""

import threading
import tkinter as tk
from pathlib import Path

from ...claude_check import (ALL_LABELS, LABELS, NETWORK_LABELS, ROUTING_NOTE, SCOPE, WEB_URL,
                             explain_check, run_claude_check)
from ...claude_network import NetworkSample, add_network_checks, run_network_checks
from ...status import STATUS_BUSY, STATUS_IDLE, STATUS_WARN
from ..widgets import button, make_scrollable, resolve_asset_path, run_background
from .base import Page, adaptive_wrap, section_card


class _CheckJob:
    """一次基础检查可随时加上全检，换肤、切页不重复发起请求。"""

    def __init__(self):
        self.cancel = threading.Event()
        self.pending = {"basic"}
        self.report = None
        self.network = None
        self.full = False


class ClaudeTab(Page):
    def __init__(self, app, parent):
        super().__init__(app, parent)
        self._expiry = None
        p = app.palette
        top = tk.Frame(self.frame, bg=p["bg"])
        top.pack(fill="x", pady=(0, 5))
        self.run_btn = button(top, "重新检查", self.run, bg=p["card2"], fg=p["fg"],
                              hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=4)
        self.run_btn.pack(side="right")
        self.copy_btn = button(top, "复制摘要", self.copy_report, bg=p["card2"], fg=p["fg"],
                               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=4)
        self.copy_btn.pack(side="right", padx=(0, 6))
        tk.Label(top, text="Claude 安全访问", bg=p["bg"], fg=p["fg"], font=app.f_ui_b).pack(side="left")
        self.stamp = tk.Label(top, bg=p["bg"], fg=p["muted"], font=app.f_tiny, anchor="w")
        self._stamp_text = ""
        self.stamp.pack(side="left", fill="x", expand=True, padx=6)
        self.stamp.bind("<Configure>", self._fit_stamp)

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
        self.full_btn = button(bottom, "一键全检", self.run_full, bg=p["accent"], fg=p["accent_fg"],
                               hover_bg=p["accent_hover"], font=app.f_ui_b, padx=10, pady=5)
        self.full_btn.pack(side="left", padx=(0, 8))
        self.rtc_btn = button(bottom, "WebRTC 自检", self.open_webrtc, bg=p["card2"], fg=p["fg"],
                              hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=4)
        self.rtc_btn.pack(side="right", padx=(8, 0))
        self._label(bottom, app.f_ui_s, p["muted"]).configure(
            text="会打开浏览器并直测双栈，检测服务可见来源 IP。")

        outer, self.canvas, content = make_scrollable(self.frame, p["bg"])
        outer.pack(fill="both", expand=True)
        self.rows = {}
        self.details = {}
        self._expanded = None
        box = section_card(content, p)
        self._add_rows(box, ("exit",))
        self.network_box = tk.Frame(box, bg=p["card"])
        self._add_rows(self.network_box, NETWORK_LABELS)
        self.divider = tk.Frame(box, height=1, bg=p["divider"])
        self.divider.pack(fill="x", pady=5)
        self._add_rows(box, [key for key in LABELS if key != "exit"])
        self._label(content, app.f_ui_s, p["muted"]).configure(
            text="点任意一行查看解析。「重新检查」只查基础项，「WebRTC 自检」只在本地运行。\n"
                 "全检会通过 ipify 直测 IPv4 和 IPv6，可能不经过系统 HTTP 代理。"
                 "浏览器会访问 ipify 和 Cloudflare STUN，返回的地址只在本机比对。\n"
                 "系统 DNS 显示本机配置，DNS 出口显示向 Akamai 发起解析的服务器。"
                 "ipwho.is 查询公网地址地区，ipapi.is 和 Tor 出口库用于核对信誉。\n"
                 + SCOPE + ROUTING_NOTE)

    def _add_rows(self, box, keys):
        app, p = self.app, self.app.palette
        for key in keys:
            title = ALL_LABELS[key]
            if key == "dns":
                tk.Frame(box, height=1, bg=p["divider"]).pack(fill="x", pady=5)
            row = tk.Frame(box, bg=p["card"])
            row.pack(fill="x", pady=1)
            dot = tk.Label(row, text="●", font=app.f_tiny, bg=p["card"], fg=p["dim"])
            dot.pack(side="left", anchor="n")
            tk.Label(row, text=title, width=10, bg=p["card"], fg=p["muted"],
                     font=app.f_ui_s, anchor="w").pack(side="left", anchor="n", padx=(5, 0))
            toggle = button(row, "解析", lambda k=key: self._explain(k), bg=p["card"], fg=p["accent"],
                            hover_bg=p["hover"], font=app.f_ui_s, padx=4, pady=0)
            toggle.pack(side="right", anchor="n")
            self.rows[key] = dot, self._label(row, app.f_ui_s, p["fg"])
            self.details[key] = toggle
            for widget in (row, *row.winfo_children()):
                if widget is not toggle:
                    widget.configure(cursor="hand2")
                    widget.bind("<Button-1>", lambda _, k=key: self._explain(k))

    def _close_detail(self):
        if self._expanded:
            key, label = self._expanded
            label.destroy()
            self.details[key].configure(text="解析")
            self._expanded = None

    def _explain(self, key):
        report = self.app._claude_report
        if not report or key not in report.checks:
            return
        already_open = self._expanded and self._expanded[0] == key
        self._close_detail()
        if already_open:
            return
        self.details[key].configure(text="收起")
        p = self.app.palette
        row = self.details[key].master
        detail = tk.Label(row.master, font=self.app.f_ui_s, bg=p["card2"], fg=p["fg"],
                          text=explain_check(key, report.checks[key]), justify="left",
                          anchor="w", padx=9, pady=6, wraplength=max(50, row.winfo_width() - 24))
        adaptive_wrap(detail).pack(after=row, fill="x", pady=(1, 6))
        self._expanded = key, detail
        self.canvas.update_idletasks()
        # Even in a short, high-DPI window keep the selected row above its explanation.
        offset = row.winfo_rooty() - self.canvas.winfo_rooty()
        bottom = detail.winfo_rooty() + detail.winfo_height() - self.canvas.winfo_rooty()
        if offset < 0 or bottom > self.canvas.winfo_height():
            height = max(1, self.canvas.bbox("all")[3])
            self.canvas.yview_moveto((self.canvas.canvasy(0) + offset - 2) / height)

    @staticmethod
    def _label(parent, font, color):
        label = tk.Label(parent, font=font, bg=parent.cget("bg"), fg=color, anchor="w", justify="left")
        adaptive_wrap(label).pack(fill="x")
        return label

    def on_show(self):
        report = self.app._claude_report
        if not self.app._claude_running and (report is None or
                                             (not report.fresh() and "webrtc" not in report.checks)):
            self.run()
        else:
            self._render()

    def _cancel_expiry(self):
        if self._expiry is not None:
            self.frame.after_cancel(self._expiry)
            self._expiry = None

    def on_destroy(self):
        self._cancel_expiry()

    def _fit_stamp(self, _event=None):
        text = self._stamp_text
        if self.app.f_tiny.measure(text) + 6 > self.stamp.winfo_width():
            text = text.split(" · ")[0]
        self.stamp.configure(text=text)

    def _render(self):
        self._cancel_expiry()
        app = self.app
        p = app.palette
        busy, report = app._claude_running, app._claude_report
        job = app._claude_job
        full = job.full if job else bool(report and "webrtc" in report.checks)
        if full and not self.network_box.winfo_manager():
            self.network_box.pack(fill="x", before=self.divider)
        elif not full:
            self.network_box.pack_forget()
        self.full_btn.configure(text="全检中…" if full and busy else "一键全检",
                                state="disabled" if busy and full else "normal")
        self.run_btn.configure(text="检查中…" if busy else "重新检查", state="disabled" if busy else "normal")
        self.copy_btn.configure(state="normal" if report and not busy else "disabled")
        self.open_btn.configure(state="normal" if not busy and report and report.can_open_web() else "disabled")
        mode = "全检" if full else "基础"
        self._stamp_text = mode + (" · " + report.checked_at[-8:] if report else "")
        self._fit_stamp()
        if busy and full:
            level, title = STATUS_BUSY, "正在全检出口、DNS、IPv6 和 WebRTC…"
            advice = "请保持浏览器自检页打开，结果会自动返回。"
        elif busy:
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
        partial = job.report if job else report
        for key, (dot, label) in self.rows.items():
            item = partial.checks.get(key) if partial else None
            self.details[key].configure(state="normal" if item and not busy else "disabled")
            color = app._level_color(item.status if item else level)
            dot.configure(fg=color)
            label.configure(text=item.detail if item else ("检查中…" if busy else "未完成"),
                            fg=color if item and item.status != STATUS_IDLE else p["muted"])

    def run_full(self):
        self.run(full=True)

    def run(self, full=False):
        app = self.app
        job = app._claude_job
        if app._closing or (job and (not full or job.full)):
            return
        start_basic = job is None
        if start_basic:
            job = app._claude_job = _CheckJob()
            app._claude_report = None
        if full:
            job.full = True
            job.pending.add("network")
        self._close_detail()
        self.canvas.yview_moveto(0)
        self._render()

        def done(part, result, error):
            if app._claude_job is not job or job.cancel.is_set():
                return
            job.pending.discard(part)
            if part == "basic":
                job.report = result if error is None else None
            else:
                job.network = result if error is None else None
            if not job.pending:
                app._claude_job = None
                report = job.report
                if report and job.full:
                    report = add_network_checks(report, job.network or NetworkSample())
                app._claude_report = report
                if report and report.address:
                    app._claude_last_ip = report.address
            current = app._tabs.get("claude")
            if current is not None:
                current._render()

        # 换肤会重建标签，任务由主窗口持有，完成时只刷新当前实例。
        if start_basic:
            previous = app._claude_last_ip
            run_background(app.root, app.root, lambda: run_claude_check(previous),
                           lambda value, error: done("basic", value, error))
        if full:
            page = resolve_asset_path("claude_network.html")
            run_background(app.root, app.root, lambda: run_network_checks(page, job.cancel),
                           lambda value, error: done("network", value, error))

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
