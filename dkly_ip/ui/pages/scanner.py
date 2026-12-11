"""Embedded scanner page."""

import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog

from ...api import ApiError
from ...config import add_history
from ...export import BLOCKLIST_FORMATS, export_blocklist, scan_rows_to_csv
from ...formatting import clip
from ...scanner import (
    SCAN_LIMIT,
    extract_ips_with_counts,
    filter_scan_entries,
    is_local_ip,
    scan_ips_batch,
)
from ...status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from ...validate import parse_bulk_input
from ..widgets import button, context_menu, run_background
from .base import Page, adaptive_wrap


LOG_TEXT_LIMIT = 5 * 1024 * 1024


class ScannerTab(Page):
    """内嵌日志风险扫描视图（支持导入日志、100 IP 极速扫描、双击回首页复核与导出封禁规则）。"""

    def __init__(self, app, parent):
        super().__init__(app, parent)
        self.last_entries = []
        self.last_invalid = []
        self.imported_counts = {}
        self.line_ips = {}
        self.active_filter = "all"
        self.cancel_event = None
        self._build()

    def _build(self):
        app = self.app
        p = app.palette

        # 底部操作栏优先固定
        btnbar = tk.Frame(self.frame, bg=p["bg"])
        btnbar.pack(side="bottom", fill="x", pady=(6, 0))

        head = tk.Frame(self.frame, bg=p["bg"])
        head.pack(fill="x", pady=(2, 4))
        self.import_btn = button(head, "导入日志", self.import_log, bg=p["card2"], fg=p["fg"],
                                 hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=3)
        self.import_btn.pack(side="right")
        button(head, "查我的公网 IP", self.check_my_network, bg=p["accent"], fg=p["accent_fg"],
               hover_bg=p["accent_hover"], font=app.f_ui_b, padx=10, pady=3).pack(side="left")
        self.clipboard_btn = button(head, "扫描剪贴板", self.scan_clipboard, bg=p["card2"], fg=p["fg"],
                                    hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=3)
        self.clipboard_btn.pack(side="left", padx=(6, 0))
        hint = tk.Label(self.frame, text="查自己的公网 IP 会在首页显示结果。批量查 IP 时，复制 IP 列表或日志，再点「扫描剪贴板」。",
                        bg=p["bg"], fg=p["muted"], font=app.f_tiny, anchor="w", justify="left")
        adaptive_wrap(hint).pack(fill="x", pady=(0, 4))

        self.entry = tk.Text(self.frame, bg=p["card"], fg=p["fg"], insertbackground=p["accent"],
                             relief="flat", font=app.f_mono, height=3,
                             highlightthickness=1, highlightbackground=p["line"])
        self.entry.pack(fill="x", pady=(0, 5))

        opts = tk.Frame(self.frame, bg=p["bg"])
        opts.pack(fill="x", pady=(0, 4))
        self.extract_mode = tk.BooleanVar(master=self.frame, value=True)
        self.skip_local = tk.BooleanVar(master=self.frame, value=True)
        for text, var in (("自动找出 IP 并统计次数", self.extract_mode), ("跳过内网地址", self.skip_local)):
            tk.Checkbutton(opts, text=text, variable=var, bg=p["bg"], fg=p["fg"],
                           activebackground=p["bg"], activeforeground=p["fg"],
                           selectcolor=p["card2"], font=app.f_tiny, highlightthickness=0).pack(side="left", padx=(0, 12))

        prog_bg = tk.Frame(self.frame, bg=p["card2"], height=4)
        prog_bg.pack(fill="x", pady=(0, 4))
        prog_bg.pack_propagate(False)
        self.prog_fill = tk.Frame(prog_bg, bg=p["accent"], height=4)

        self.summary_label = tk.Label(self.frame, text="等待批量扫描 · 每次最多 %d 个不同 IP" % SCAN_LIMIT,
                                      bg=p["bg"], fg=p["dim"], font=app.f_tiny, anchor="w")
        adaptive_wrap(self.summary_label).pack(fill="x", pady=(0, 4))

        filter_bar = tk.Frame(self.frame, bg=p["bg"])
        filter_bar.pack(fill="x", pady=(0, 4))
        self.filter_btns = {}
        for mode, label in (("all", "全部 (0)"), ("risk", "高风险 (0)"),
                            ("warn_risk", "注意+风险 (0)"), ("clean", "纯净 (0)")):
            b = button(filter_bar, label, lambda m=mode: self._set_filter(m),
                       bg=p["card2"], fg=p["muted"], font=app.f_tiny, padx=8, pady=2)
            b.pack(side="left", padx=(0, 5))
            self.filter_btns[mode] = b
        self._update_filter_styles()

        cols = tk.Frame(self.frame, bg=p["bg"])
        cols.pack(fill="both", expand=True)
        self.result = tk.Text(cols, bg=p["card"], fg=p["fg"], font=app.f_mono, relief="flat", bd=0,
                              highlightthickness=1, highlightbackground=p["line"], wrap="none",
                              width=1, height=1, cursor="arrow")
        sy = tk.Scrollbar(cols, command=self.result.yview, width=10)
        sx = tk.Scrollbar(cols, orient="horizontal", command=self.result.xview, width=10)
        sy.pack(side="right", fill="y")
        sx.pack(side="bottom", fill="x")
        self.result.pack(side="left", fill="both", expand=True)
        self.result.configure(yscrollcommand=sy.set, xscrollcommand=sx.set, state="disabled")
        self.result.tag_configure("risk", foreground=p["red"])
        self.result.tag_configure("warn", foreground=p["warn_fg"])
        self.result.tag_configure("clean", foreground=p["green_fg"])
        self.result.tag_configure("err", foreground=p["red"])
        self.result.tag_configure("muted", foreground=p["dim"])
        self.result.tag_configure("head", foreground=p["muted"])
        self.result.bind("<Double-Button-1>", self._on_double_click)
        self._show_lines([("暂无扫描结果。扫描后，双击 IP 可在首页复核。", "muted")])

        self.go_btn = button(btnbar, "开始扫描", self.do_scan_or_cancel, bg=p["accent"], fg=p["accent_fg"],
                             font=app.f_ui_b, padx=14, pady=4)
        self.go_btn.pack(side="left")
        button(btnbar, "复制结果", lambda: app._clipboard(self.result.get("1.0", "end").strip()),
               bg=p["card2"], fg=p["muted"], hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=4).pack(side="left", padx=(6, 0))
        button(btnbar, "导出 CSV", self.export_csv, bg=p["card2"], fg=p["muted"],
               hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=4).pack(side="left", padx=(6, 0))
        self.block_btn = button(btnbar, "封禁规则 ▾", self._open_blocklist_menu, bg=p["card2"], fg=p["fg"],
                                hover_bg=p["hover"], font=app.f_ui_s, padx=9, pady=4)
        self.block_btn.pack(side="left", padx=(6, 0))
        self.export_status = tk.Label(btnbar, text="", bg=p["bg"], fg=p["muted"], font=app.f_tiny)
        self.export_status.pack(side="right")

    def on_destroy(self):
        self.cancel_active()

    def cancel_active(self):
        if self.cancel_event is not None:
            self.cancel_event.set()

    def _set_progress(self, done, total):
        if not self.frame.winfo_exists():
            return
        ratio = min(1.0, max(0.0, done / float(total))) if total else 0.0
        if ratio <= 0:
            self.prog_fill.place_forget()
        else:
            self.prog_fill.place(x=0, y=0, relwidth=ratio, relheight=1.0)
        self.summary_label.configure(text="正在扫描… %d / %d" % (done, total), fg=self.app.palette["accent"])

    def _show_lines(self, lines):
        self.line_ips.clear()
        self.result.configure(state="normal")
        self.result.delete("1.0", "end")
        for idx, item in enumerate(lines, start=1):
            text, tag = item[0], item[1]
            if len(item) > 2 and item[2]:
                self.line_ips[idx] = item[2]
            self.result.insert("end", text + "\n", tag)
        self.result.configure(state="disabled")

    def _update_filter_styles(self):
        p = self.app.palette
        counts = {
            "all": len(self.last_entries),
            "risk": sum(1 for e in self.last_entries if e["level"] == STATUS_RISK),
            "warn_risk": sum(1 for e in self.last_entries if e["level"] in (STATUS_RISK, STATUS_WARN)),
            "clean": sum(1 for e in self.last_entries if e["level"] == STATUS_CLEAN),
        }
        labels = {
            "all": "全部 (%d)" % counts["all"],
            "risk": "高风险 (%d)" % counts["risk"],
            "warn_risk": "注意+风险 (%d)" % counts["warn_risk"],
            "clean": "纯净 (%d)" % counts["clean"],
        }
        for mode, btn in self.filter_btns.items():
            is_on = mode == self.active_filter
            btn.configure(text=labels[mode], bg=p["accent"] if is_on else p["card2"],
                          fg=p["accent_fg"] if is_on else p["muted"])

    def _render_filtered(self):
        self._update_filter_styles()
        visible = filter_scan_entries(self.last_entries, self.active_filter)
        if not visible and not self.last_invalid:
            self._show_lines([("当前筛选条件下无匹配 IP", "muted")])
            return
        lines = [
            ("%-6s %-4s %-5s %-16s %-11s %-20s %s" % (
                "等级", "风险", "次数", "IP 地址", "位置", "网络 / 组织", "判定摘要"), "head"),
            ("-" * 86, "muted"),
        ]
        badge_map = {STATUS_RISK: ("高风险", "risk"), STATUS_WARN: ("注意", "warn"),
                     STATUS_CLEAN: ("纯净", "clean"), "error": ("失败", "err")}
        for item in visible:
            badge, tag = badge_map.get(item["level"], ("未知", "muted"))
            score_s = "%3d" % item["score"] if item["score"] >= 0 else "  -"
            cnt_s = "%4dx" % item["count"]
            place = "/".join(x for x in (item["cc"], item["city"]) if x) or "-"
            org = clip(item["org"] or "-", 18)
            detail = ("ERROR: %s" % item["error"]) if item["error"] else (
                item["reasons"][0] if item["reasons"] else item["label"])
            row = "%-6s %s  %s %-16s %-11s %-20s %s" % (
                badge, score_s, cnt_s, item["ip"], clip(place, 10), org, detail)
            lines.append((row, tag, item["ip"]))
        if self.active_filter == "all" and self.last_invalid:
            for bad in self.last_invalid:
                lines.append(("%-6s  -     -   %-16s 不是合法 IP" % ("非法", bad), "err"))
        self._show_lines(lines)

    def _set_filter(self, mode):
        self.active_filter = mode
        if self.last_entries or self.last_invalid:
            self._render_filtered()
        else:
            self._update_filter_styles()

    def _on_double_click(self, event):
        line_no = int(self.result.index("@%d,%d" % (event.x, event.y)).split(".")[0])
        ip_val = self.line_ips.get(line_no)
        if ip_val:
            self.app.switch_tab("home")
            self.app.query_value(ip_val)

    def check_my_network(self):
        self.app.switch_tab("home")
        self.app.check_self_ip()

    def scan_clipboard(self):
        if self.cancel_event is not None:
            return
        try:
            raw = self.frame.clipboard_get()
        except tk.TclError:
            self._input_hint("请先复制要扫描的 IP 或日志文字。")
            return
        if len(raw) > LOG_TEXT_LIMIT:
            self._input_hint("剪贴板内容太长。请复制需要检查的片段，或选择「导入日志」。")
            return
        if self._load_log_text(raw):
            self.do_scan_or_cancel()

    def _input_hint(self, text):
        self.summary_label.configure(text=text, fg=self.app.palette["warn_fg"])

    def import_log(self):
        if self.cancel_event is not None:
            return
        path = filedialog.askopenfilename(
            parent=self.app.root, title="选择日志文件",
            filetypes=[("日志与文本文件", "*.log *.txt *.csv *.json"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read(LOG_TEXT_LIMIT)
        except OSError as exc:
            self._input_hint("读取日志失败：%s" % exc)
            return
        self._load_log_text(raw)

    def _load_log_text(self, raw):
        ips, counts, skipped = extract_ips_with_counts(raw, exclude_local=self.skip_local.get())
        if not ips:
            if skipped:
                self._input_hint("只找到内网地址。要检测自己的公网 IP，请点击「查我的公网 IP」。")
            else:
                self._input_hint("没有找到 IP 地址。可以复制 8.8.8.8 这样的地址后再试。")
            return False
        preview = ips[:SCAN_LIMIT]
        self.extract_mode.set(True)
        self.imported_counts = {ip: counts[ip] for ip in preview}
        self.entry.delete("1.0", "end")
        self.entry.insert("1.0", "\n".join("%s  # %dx" % (ip, counts[ip]) for ip in preview))
        skip_note = " · 已忽略 %d 次内网" % skipped if skipped else ""
        self.summary_label.configure(
            text="已载入 %d 个 IP%s，点击「开始扫描」" % (len(preview), skip_note),
            fg=self.app.palette["accent"])
        return True

    def do_scan_or_cancel(self):
        app = self.app
        p = app.palette
        if self.cancel_event is not None:
            self.cancel_event.set()
            self.go_btn.configure(text="中止中…", state="disabled")
            return

        text = self.entry.get("1.0", "end")
        extracting = self.extract_mode.get()
        ignore_local = self.skip_local.get()
        if extracting:
            ips, counts, skipped = extract_ips_with_counts(text, exclude_local=ignore_local)
            if self.imported_counts and all(ip in self.imported_counts and counts.get(ip) == 1 for ip in ips):
                counts = {ip: self.imported_counts[ip] for ip in ips}
                ips = sorted(ips, key=lambda ip: -counts[ip])
            else:
                self.imported_counts.clear()
            invalid = []
        else:
            self.imported_counts.clear()
            ips, invalid = parse_bulk_input(text)
            skipped = 0
            if ignore_local:
                before = len(ips)
                ips = [ip for ip in ips if not is_local_ip(ip)]
                skipped = before - len(ips)
            counts = {ip: 1 for ip in ips}

        self.last_entries, self.last_invalid = [], invalid
        self.export_status.configure(text="")
        if not ips:
            msg = ("没有可扫描的公网 IP。可以点击上方「查我的公网 IP」。" if skipped else
                   "可以粘贴 IP 列表，或点击上方「扫描剪贴板」。")
            self._show_lines([(msg, "err")])
            self._input_hint(msg)
            self._update_filter_styles()
            return
        ips = ips[:SCAN_LIMIT]
        key = app.cfg.get("api_key") or None
        ev = threading.Event()
        self.cancel_event = ev
        self.go_btn.configure(text="中止扫描", bg=p["red"], fg="#ffffff")
        self.clipboard_btn.configure(state="disabled")
        self.import_btn.configure(state="disabled")
        self._set_progress(0, len(ips))
        self._show_lines([("正在并发扫描 %d 个唯一 IP…" % len(ips), "muted")])

        progress = displayed_progress = (0, len(ips))

        def on_prog(done_count, total):
            nonlocal progress
            progress = (done_count, total)

        def show_progress():
            nonlocal displayed_progress
            latest = progress
            if latest != displayed_progress:
                displayed_progress = latest
                self._set_progress(*latest)

        def done(res, error):
            self.cancel_event = None
            self.go_btn.configure(state="normal", text="开始扫描", bg=p["accent"], fg=p["accent_fg"])
            self.clipboard_btn.configure(state="normal")
            self.import_btn.configure(state="normal")
            self.prog_fill.place_forget()
            if error is not None:
                msg = str(error) if isinstance(error, ApiError) else "扫描失败：%s" % error
                self._show_lines([(msg, "err")])
                self.summary_label.configure(text=msg, fg=p["red"])
                return
            self.last_entries = res["entries"]
            s = res["summary"]
            top_cc = " ".join("%s(%d)" % (cc, n) for cc, n in s["top_countries"])
            parts = ["共 %d IP" % s["total"], "高风险 %d" % s["risk"],
                     "注意 %d" % s["warn"], "纯净 %d" % s["clean"]]
            if top_cc:
                parts.append("Top: " + top_cc)
            color = p["red"] if s["risk"] else (p["warn_fg"] if s["warn"] else p["green_fg"])
            self.summary_label.configure(text=" · ".join(parts), fg=color)
            self.active_filter = "all"
            self._render_filtered()
            history = app.history
            for item in self.last_entries[:10]:
                if item["info"]:
                    place = " / ".join(x for x in (item["cc"], item["city"]) if x) or "?"
                    history = add_history(history, item["ip"], "ip", place)
            if history is not app.history:
                app._save_history(history)
            app.set_status("日志扫描完成 · %d IP（高风险 %d）" % (s["total"], s["risk"]), color)

        run_background(app.root, self.frame,
                       lambda: scan_ips_batch(ips, key, counts=counts, progress_cb=on_prog, cancel_event=ev),
                       done, on_wait=show_progress)

    def export_csv(self):
        p = self.app.palette
        visible = filter_scan_entries(self.last_entries, self.active_filter)
        if not visible and not self.last_invalid:
            self.export_status.configure(text="无结果可导出", fg=p["red"])
            return
        path = filedialog.asksaveasfilename(
            parent=self.app.root, title="导出扫描结果 CSV", defaultextension=".csv",
            initialfile=datetime.now().strftime("pureip-scan-%Y%m%d-%H%M%S.csv"),
            filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as out:
                out.write(scan_rows_to_csv(visible, self.last_invalid if self.active_filter == "all" else ()))
        except OSError:
            self.export_status.configure(text="CSV 导出失败", fg=p["red"])
        else:
            self.export_status.configure(text="CSV 导出成功", fg=p["green_fg"])

    def _export_rules(self, fmt, save_file):
        p = self.app.palette
        targets = [e for e in filter_scan_entries(self.last_entries, self.active_filter) if e["level"] != "error"]
        if not targets:
            self.export_status.configure(text="无可导出 IP", fg=p["red"])
            return
        content = export_blocklist(targets, fmt)
        if not save_file:
            self.app._clipboard(content)
            self.export_status.configure(text="已复制 %d 条 %s 规则" % (len(targets), fmt), fg=p["green_fg"])
            return
        ext = {"nginx": ".conf", "iptables": ".sh", "netsh": ".bat", "plain": ".txt"}.get(fmt, ".txt")
        path = filedialog.asksaveasfilename(
            parent=self.app.root, title="保存封禁规则", defaultextension=ext,
            initialfile=datetime.now().strftime("pureip-block-%s-%%Y%%m%%d%s" % (fmt, ext)),
            filetypes=[("规则文件", "*" + ext), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content + "\n")
        except OSError:
            self.export_status.configure(text="保存失败", fg=p["red"])
        else:
            self.export_status.configure(text="已保存 %d 条规则" % len(targets), fg=p["green_fg"])

    def _open_blocklist_menu(self):
        p = self.app.palette
        menu = context_menu(self.frame, p)
        for fmt, label in BLOCKLIST_FORMATS:
            menu.add_command(label="复制 " + label, command=lambda f=fmt: self._export_rules(f, False))
        menu.add_separator()
        for fmt, label in BLOCKLIST_FORMATS:
            menu.add_command(label="保存 " + label + "…", command=lambda f=fmt: self._export_rules(f, True))
        self.app._menu_open = True
        try:
            menu.tk_popup(self.block_btn.winfo_rootx(), self.block_btn.winfo_rooty())
        finally:
            self.app._menu_open = False
            menu.grab_release()
