"""PureIP v3.0 统一单窗口内嵌标签页视图（体检 / 扫描 / 护盾 / 历史 / 设置与更新）。"""

import os
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from tkinter import filedialog

from .. import __version__
from ..api import ApiError, clear_cache, lookup_ip
from ..autostart import (SUPPORTED as AUTOSTART_SUPPORTED, is_autostart_enabled,
                         is_autostart_minimized, set_autostart)
from ..config import (KEY_DECRYPT_FAILED, add_history, alert_on_risk_enabled,
                      auto_check_self_enabled, auto_check_update_enabled, auto_shrink_orb_enabled,
                      autostart_minimized_enabled, close_to_tray_enabled, filter_history,
                      global_hotkey_enabled, monitor_interval_seconds, theme_name, web_guard_enabled)
from ..env_check import PROBE_SERVICES, check_environment, compute_risk_score, run_full_diagnostics
from ..export import BLOCKLIST_FORMATS, export_blocklist, scan_rows_to_csv
from ..formatting import clip
from ..reputation import SIGNALS, SOURCES, build_reputation
from ..scanner import (SCAN_LIMIT, extract_ips_with_counts, filter_scan_entries,
                       is_local_ip, scan_ips_batch)
from ..status import STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..updater import (RELEASES_PAGE, UpdateCancelled, UpdateDestinationError, UpdateError,
                       check_for_update, discard_update_file, download_release_asset,
                       launch_windows_update, running_executable, stage_release_asset)
from ..validate import parse_bulk_input
from ..web_guard import whitelist_domains
from ..win_browser_monitor import SUPPORTED as BROWSER_SUPPORTED
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED
from ..win_tray import SUPPORTED as TRAY_SUPPORTED
from .theme import THEMES
from .widgets import OrbitGauge, button, make_scrollable, run_background


def _section_card(parent, p, title=None, right_builder=None):
    box = tk.Frame(parent, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
    box.pack(fill="x", pady=(0, 8))
    inner = tk.Frame(box, bg=p["card"])
    inner.pack(fill="x", padx=12, pady=9)
    if title:
        head = tk.Frame(inner, bg=p["card"])
        head.pack(fill="x", pady=(0, 5))
        tk.Label(head, text=title, bg=p["card"], fg=p["fg"],
                 font=("Microsoft YaHei UI", 9, "bold"), anchor="w").pack(side="left")
        if right_builder is not None:
            right_builder(head)
    return inner


class DiagnosticsTab:
    """内嵌环境体检视图。"""

    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
        self._running = False
        self._loaded = False
        self._build()

    def _build(self):
        app = self.app
        p = app.palette
        self.egress_info = None
        self.env = {}
        self.risk = None
        self.reputation = None
        self.probe_results = []

        # 顶部总评 + Open Orbit 圆环仪表 + 操作按钮（右侧按钮先 pack，绝不被左侧文字挤出窗口）
        head = tk.Frame(self.frame, bg=p["bg"])
        head.pack(fill="x", pady=(2, 6))
        self.retest_btn = button(head, "重新体检", lambda: self.run(use_cache=False),
                                 bg=p["accent"], fg=p["accent_fg"], hover_bg=p["accent_hover"],
                                 font=app.f_ui_s, padx=10, pady=4)
        self.retest_btn.pack(side="right", anchor="center")
        self.copy_btn = button(head, "复制报告", self.copy_report, bg=p["card2"], fg=p["fg"],
                               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=4)
        self.copy_btn.pack(side="right", anchor="center", padx=(0, 6))
        self.diag_gauge = OrbitGauge(head, size=50, bg=p["bg"], palette=p)
        self.diag_gauge.pack(side="left", padx=(0, 10))
        score_col = tk.Frame(head, bg=p["bg"])
        score_col.pack(side="left", fill="x", expand=True)
        self.score_label = tk.Label(score_col, text="点击「重新体检」开始深度检测", bg=p["bg"],
                                    fg=p["fg"], font=app.f_ui_b, anchor="w")
        self.score_label.pack(fill="x")
        self.source_label = tk.Label(score_col, text="", bg=p["bg"], fg=p["muted"],
                                     font=app.f_tiny, anchor="w", justify="left", wraplength=290)
        self.source_label.pack(fill="x", pady=(2, 0))

        bar_bg = tk.Frame(self.frame, bg=p["card2"], height=3)
        bar_bg.pack(fill="x", pady=(0, 8))
        bar_bg.pack_propagate(False)
        self.bar_fill = tk.Frame(bar_bg, height=3)

        outer, self.canvas, content = make_scrollable(self.frame, p["bg"])
        outer.pack(fill="both", expand=True)

        # 卡片 1：出口与信誉
        env_card = _section_card(content, p, "出口画像、多源信号与泄漏检测")
        self.rows = {}
        for key, title in (
            ("ip", "当前出口"), ("ptr", "PTR 反解"), ("signals", "风险信号"),
            ("dnsbl", "DNSBL 黑名单"), ("tz", "时区比对"), ("locale", "系统语言"),
            ("native", "原生判定"), ("dual_stack", "双栈泄漏"), ("dns_leak", "DNS 出口"),
        ):
            r = tk.Frame(env_card, bg=p["card"])
            r.pack(fill="x", pady=2)
            tk.Label(r, text=title, bg=p["card"], fg=p["dim"], font=app.f_ui_s,
                     width=11, anchor="w").pack(side="left", anchor="n")
            val = tk.Label(r, text="—", bg=p["card"], fg=p["fg"], font=app.f_ui_s,
                           anchor="w", justify="left", wraplength=410)
            val.pack(side="left", fill="x", expand=True)
            self.rows[key] = val

        # 卡片 2：五维扣分
        dim_card = _section_card(content, p, "五维扣分明细")
        self.dim_label = tk.Label(dim_card, text="—", bg=p["card"], fg=p["muted"],
                                  font=app.f_ui_s, anchor="w", justify="left", wraplength=500)
        self.dim_label.pack(fill="x")

        # 卡片 3：AI 与常用服务
        self.probe_status = None

        def _probe_right(h):
            self.probe_status = tk.Label(h, text="等待测速…", bg=p["card"], fg=p["dim"], font=app.f_tiny)
            self.probe_status.pack(side="right")

        probe_card = _section_card(content, p, "AI 与常用服务实测", _probe_right)
        self.probe_rows = {}
        for name, _url in PROBE_SERVICES:
            r = tk.Frame(probe_card, bg=p["card"])
            r.pack(fill="x", pady=2)
            dot = tk.Label(r, text="●", bg=p["card"], fg=p["dim"], font=app.f_tiny)
            dot.pack(side="left", padx=(0, 6))
            tk.Label(r, text=name, bg=p["card"], fg=p["fg"], font=app.f_mono,
                     width=9, anchor="w").pack(side="left")
            val = tk.Label(r, text="等待测速…", bg=p["card"], fg=p["dim"],
                           font=app.f_ui_s, anchor="w")
            val.pack(side="left", fill="x", expand=True)
            self.probe_rows[name] = (dot, val)

    def on_show(self):
        if not self._loaded and not self._running:
            self.run(use_cache=True)

    def _status_color(self, status):
        p = self.app.palette
        return {STATUS_CLEAN: p["green_fg"], STATUS_WARN: p["warn_fg"],
                STATUS_RISK: p["red"]}.get(status, p["muted"])

    def _profile_details(self):
        info = self.egress_info or {}
        rep = self.reputation
        ip_line = info.get("ip") or "未检测"
        parts = [x for x in (info.get("cc") or rep["cc"], info.get("city"),
                             "AS%d" % rep["asn"] if rep["asn"] else "", rep["line_label"]) if x]
        if parts:
            ip_line += " · " + " / ".join(parts)
        ptr = rep.get("ptr") or ""
        ptr_names = {
            "datacenter": "机房特征", "residential": "住宅/宽带特征",
            "mobile": "移动网络特征", "unknown": "特征未知", "none": "无可用 PTR",
        }
        ptr_kind = ptr_names.get(rep.get("ptr_type"), "特征未知")
        ptr_text = ("%s（%s）" % (ptr, ptr_kind)) if ptr else ptr_kind
        signals = [
            "%s %d/%d" % (label, rep["signals"][flag]["hits"], rep["signals"][flag]["reported"])
            for flag, label in SIGNALS.items()
            if rep["signals"][flag]["hits"] or flag in ("vpn", "proxy", "tor", "hosting")
        ]
        return ip_line, ptr_text, " · ".join(signals)

    def _dimension_lines(self):
        if self.risk is None:
            return ["未获取本机出口"]
        lines = []
        for dim in self.risk["dimensions"].values():
            detail = "；".join(
                "%s +%d" % (item["label"], item["points"]) for item in dim["items"]
            ) or "未扣分"
            lines.append("%s：%d/%d（%s）" % (dim["label"], dim["score"], dim["cap"], detail))
        return lines

    def _refresh_view(self):
        p = self.app.palette
        rep = self.reputation
        env = self.env
        if self.risk is None:
            self.score_label.configure(text="未获取本机出口", fg=p["muted"])
            self.diag_gauge.set_state(None, STATUS_IDLE)
            self.bar_fill.place_forget()
        else:
            c = self._status_color(self.risk["level"])
            self.score_label.configure(
                text="综合风险：%d / 100 · %s" % (self.risk["score"], self.risk["label"]), fg=c)
            self.diag_gauge.set_state(self.risk["score"], self.risk["level"])
            ratio = max(0.04, min(1.0, self.risk["score"] / 100.0))
            self.bar_fill.configure(bg=c)
            self.bar_fill.place(relx=0, rely=0, relwidth=ratio, relheight=1)

        src_names = " / ".join(rep["sources"]) if rep["sources"] else "无"
        self.source_label.configure(text="多源验证：%d/%d 源（%s）" % (
            rep["sources_ok"], rep["sources_total"], src_names))

        if self.egress_info:
            ip_line, ptr_text, signals_text = self._profile_details()
            self.rows["ip"].configure(text=ip_line, fg=p["fg"])
            self.rows["ptr"].configure(text=ptr_text, fg=p["muted"])
            self.rows["signals"].configure(text=signals_text, fg=p["muted"])
        else:
            self.rows["ip"].configure(text="未检测（请先在首页点「本机」）", fg=p["dim"])
            self.rows["ptr"].configure(text="—", fg=p["dim"])
            self.rows["signals"].configure(text="—", fg=p["dim"])

        dnsbl = rep["dnsbl"]
        dnsbl_color = p["red"] if dnsbl["hits"] else (p["green_fg"] if dnsbl["checked"] else p["muted"])
        self.rows["dnsbl"].configure(text=dnsbl["detail"], fg=dnsbl_color)
        self.rows["tz"].configure(
            text=env.get("tz_detail", "—"),
            fg=p["green_fg"] if env.get("tz_match") is True else (
                p["warn_fg"] if env.get("tz_match") is False else p["muted"]),
        )
        self.rows["locale"].configure(
            text=env.get("locale_detail", "—"),
            fg=p["warn_fg"] if env.get("locale_warn") else p["muted"],
        )
        for field in ("native", "dual_stack", "dns_leak"):
            self.rows[field].configure(
                text=env.get(field + "_detail", "—"),
                fg=self._status_color(env.get(field + "_status")),
            )
        self.dim_label.configure(text="\n".join(self._dimension_lines()))

    def copy_report(self):
        if self.reputation is None:
            return
        lines = ["PureIP 环境体检报告"]
        if self.risk is not None:
            lines.append("综合风险分：%d/100 (%s)" % (self.risk["score"], self.risk["label"]))
            lines.append("扣分项：%s" % ("；".join(self.risk["reasons"]) or "无"))
        if self.egress_info:
            ip_line, ptr_text, signals_text = self._profile_details()
            lines.extend(("当前出口：" + ip_line, "PTR 反向解析：" + ptr_text, "多源风险信号：" + signals_text))
        lines.append("DNSBL：%s" % self.reputation["dnsbl"]["detail"])
        for k, name in (("tz_detail", "时区比对"), ("locale_detail", "系统语言"),
                        ("native_detail", "原生判定"), ("dual_stack_detail", "双栈泄漏"),
                        ("dns_leak_detail", "DNS 出口")):
            lines.append("%s：%s" % (name, self.env.get(k, "—")))
        lines.extend(["", "五维扣分明细", *self._dimension_lines(), "", "AI 与常用服务实测"])
        for item in self.probe_results:
            lines.append("%s：%s" % (item["name"], item["summary"]))
        self.app._clipboard("\n".join(lines))

    def run(self, use_cache=False):
        app = self.app
        p = app.palette
        self._running = True
        self._loaded = True
        egress = (app._egress or {}).get("info")
        if egress is None and app.last_result and app.last_result.get("kind") == "ip" and app.last_result.get("self_check"):
            egress = app.last_result.get("data")
        self.egress_info = egress
        api_key = app.cfg.get("api_key") or None
        self.env = check_environment(egress)
        self.reputation = (egress or {}).get("reputation") or build_reputation(egress)
        completed = (egress or {}).get("diagnostics") or {}
        self.risk = (completed.get("risk") or compute_risk_score(egress, self.env, self.reputation)) if egress else None
        self._refresh_view()

        self.copy_btn.configure(state="disabled")
        self.retest_btn.configure(state="disabled", text="体检中…")
        self.probe_status.configure(text="并发检测中…", fg=p["accent"])
        for dot, val in self.probe_rows.values():
            dot.configure(fg=p["accent"])
            val.configure(text="检测中…", fg=p["muted"])

        def done(result, error):
            self._running = False
            self.copy_btn.configure(state="normal")
            self.retest_btn.configure(state="normal", text="重新体检")
            if error is not None:
                self.probe_status.configure(text="体检未完成", fg=p["red"])
                return
            self.env = result["env"]
            self.reputation = result["reputation"]
            self.risk = result["risk"] if egress else None
            self.probe_results = list(result["probes"])
            if egress:
                app._refresh_ip_assessment(egress, self.reputation, result)
            ok_cnt = sum(1 for item in self.probe_results if item["status"] == STATUS_CLEAN)
            self.probe_status.configure(
                text="%d / %d 可用" % (ok_cnt, len(self.probe_results)),
                fg=p["green_fg"] if ok_cnt == len(self.probe_results) else p["warn_fg"],
            )
            self._refresh_view()
            for item in self.probe_results:
                dot, val = self.probe_rows[item["name"]]
                c = self._status_color(item["status"])
                dot.configure(fg=c)
                val.configure(text=item["summary"], fg=c)

        run_background(app.root, self.frame, lambda: run_full_diagnostics(egress, api_key, use_cache=use_cache), done)


class ScannerTab:
    """内嵌日志风险扫描视图（支持导入日志、100 IP 极速扫描、双击回首页复核与导出封禁规则）。"""

    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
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

        # 顶部工具栏（右侧按钮先 pack 防被挤出）
        head = tk.Frame(self.frame, bg=p["bg"])
        head.pack(fill="x", pady=(2, 4))
        button(head, "导入日志", self.import_log, bg=p["card2"], fg=p["fg"],
               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=2).pack(side="right")
        tk.Label(head, text="粘贴日志或导入文件（单次最多 %d 个唯一 IP）" % SCAN_LIMIT,
                 bg=p["bg"], fg=p["muted"], font=app.f_tiny, anchor="w").pack(side="left", fill="x", expand=True)

        self.entry = tk.Text(self.frame, bg=p["card"], fg=p["fg"], insertbackground=p["accent"],
                             relief="flat", font=app.f_mono, height=3,
                             highlightthickness=1, highlightbackground=p["line"])
        self.entry.pack(fill="x", pady=(0, 5))

        opts = tk.Frame(self.frame, bg=p["bg"])
        opts.pack(fill="x", pady=(0, 4))
        self.extract_mode = tk.BooleanVar(master=self.frame, value=True)
        self.skip_local = tk.BooleanVar(master=self.frame, value=True)
        for text, var in (("提取文本中的 IP（统计频次）", self.extract_mode), ("忽略内网/回环 IP", self.skip_local)):
            tk.Checkbutton(opts, text=text, variable=var, bg=p["bg"], fg=p["fg"],
                           activebackground=p["bg"], activeforeground=p["fg"],
                           selectcolor=p["card2"], font=app.f_tiny, highlightthickness=0).pack(side="left", padx=(0, 12))

        prog_bg = tk.Frame(self.frame, bg=p["card2"], height=4)
        prog_bg.pack(fill="x", pady=(0, 4))
        prog_bg.pack_propagate(False)
        self.prog_fill = tk.Frame(prog_bg, bg=p["accent"], height=4)

        self.summary_label = tk.Label(self.frame, text="就绪 · 双击结果行可在「首页」深度复核",
                                      bg=p["bg"], fg=p["dim"], font=app.f_tiny, anchor="w")
        self.summary_label.pack(fill="x", pady=(0, 4))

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

    def on_show(self):
        pass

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

    def import_log(self):
        p = self.app.palette
        path = filedialog.askopenfilename(
            parent=self.app.root, title="选择日志文件",
            filetypes=[("日志与文本文件", "*.log *.txt *.csv *.json"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read(5 * 1024 * 1024)
        except OSError as exc:
            self.export_status.configure(text="读取失败：%s" % exc, fg=p["red"])
            return
        self.extract_mode.set(True)
        ips, counts, skipped = extract_ips_with_counts(raw, exclude_local=self.skip_local.get())
        if not ips:
            self.export_status.configure(text="未提取到公网 IP", fg=p["warn_fg"])
            return
        preview = ips[:SCAN_LIMIT]
        self.imported_counts = {ip: counts[ip] for ip in preview}
        self.entry.delete("1.0", "end")
        self.entry.insert("1.0", "\n".join("%s  # %dx" % (ip, counts[ip]) for ip in preview))
        skip_note = " · 已忽略 %d 次内网" % skipped if skipped else ""
        self.summary_label.configure(
            text="已载入 %d 个唯一 IP%s，点击「开始扫描」" % (len(preview), skip_note), fg=p["accent"])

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
            msg = "未提取到可扫描的公网 IP" if skipped else "请先输入或导入包含 IP 的文本"
            self._show_lines([(msg, "err")])
            self._update_filter_styles()
            return
        ips = ips[:SCAN_LIMIT]
        key = app.cfg.get("api_key") or None
        ev = threading.Event()
        self.cancel_event = ev
        self.go_btn.configure(text="中止扫描", bg=p["red"], fg="#ffffff")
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
        menu = tk.Menu(self.frame, tearoff=0, bg=p["card"], fg=p["fg"],
                       activebackground=p["accent"], activeforeground=p["accent_fg"], bd=0)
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


class GuardTab:
    """内嵌全浏览器网页安全护盾视图（含白名单增删管理）。"""

    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
        self.recent = []
        self._build()

    def _build(self):
        app = self.app
        p = app.palette

        # 状态头部卡片（右侧按钮先 pack）
        top_card = _section_card(self.frame, p)
        row = tk.Frame(top_card, bg=p["card"])
        row.pack(fill="x")
        self.toggle_btn = button(row, "暂停护盾", self._toggle, bg=p["accent"], fg=p["accent_fg"],
                                 hover_bg=p["accent_hover"], font=app.f_ui_s, padx=10, pady=3)
        self.toggle_btn.pack(side="right")
        if not BROWSER_SUPPORTED:
            self.toggle_btn.configure(state="disabled")
        button(row, "刷新", self.refresh, bg=p["card2"], fg=p["muted"], hover_bg=p["hover"],
               font=app.f_ui_s, padx=8, pady=3).pack(side="right", padx=(0, 6))
        self.status_lbl = tk.Label(row, text="", bg=p["card"], fg=p["fg"], font=app.f_ui_b, anchor="w")
        self.status_lbl.pack(side="left", fill="x", expand=True)
        tk.Label(top_card, text="后台静默监测 Chrome / Edge / Firefox / Brave / Tabbit 等浏览器前台网址；安全网页不打扰，发现钓鱼/高危立即弹窗预警。",
                 bg=p["card"], fg=p["dim"], font=app.f_tiny, justify="left", wraplength=500,
                 anchor="w").pack(fill="x", pady=(4, 0))

        # 最近检测记录
        rec_head = tk.Frame(self.frame, bg=p["bg"])
        rec_head.pack(fill="x", pady=(2, 4))
        tk.Label(rec_head, text="本次运行检测记录", bg=p["bg"], fg=p["muted"], font=app.f_ui_s).pack(side="left")
        button(rec_head, "信任选中域名", self._trust_selected, bg=p["card2"], fg=p["accent"],
               hover_bg=p["hover"], font=app.f_tiny, padx=8, pady=2).pack(side="right")

        rec_box = tk.Frame(self.frame, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        rec_box.pack(fill="both", expand=True, pady=(0, 8))
        sc = tk.Scrollbar(rec_box, orient="vertical", width=10)
        sc.pack(side="right", fill="y")
        self.rows = tk.Listbox(rec_box, bg=p["card"], fg=p["fg"], selectbackground=p["accent"],
                               selectforeground=p["accent_fg"], relief="flat", bd=0,
                               highlightthickness=0, font=app.f_mono, yscrollcommand=sc.set,
                               exportselection=False)
        self.rows.pack(side="left", fill="both", expand=True, padx=6, pady=4)
        sc.configure(command=self.rows.yview)

        # 白名单管理卡片
        wl_head = tk.Frame(self.frame, bg=p["bg"])
        wl_head.pack(fill="x", pady=(0, 4))
        self.wl_title = tk.Label(wl_head, text="已信任白名单 (0)", bg=p["bg"], fg=p["muted"], font=app.f_ui_s)
        self.wl_title.pack(side="left")
        button(wl_head, "移除选中", self._remove_whitelist, bg=p["card2"], fg=p["red"],
               hover_bg=p["hover"], font=app.f_tiny, padx=8, pady=2).pack(side="right")

        wl_box = tk.Frame(self.frame, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        wl_box.pack(fill="x")
        self.wl_list = tk.Listbox(wl_box, bg=p["card"], fg=p["fg"], selectbackground=p["accent"],
                                  selectforeground=p["accent_fg"], relief="flat", bd=0,
                                  highlightthickness=0, font=app.f_mono, height=3, exportselection=False)
        self.wl_list.pack(fill="x", padx=6, pady=4)

    def on_show(self):
        self.refresh()

    def refresh(self):
        app = self.app
        p = app.palette
        enabled = web_guard_enabled(app.cfg)
        if not BROWSER_SUPPORTED:
            state_txt, color = "当前平台仅支持首页手动网址检测", p["muted"]
        elif enabled:
            state_txt, color = ("● 网页护盾运行中" if app._web_monitor.active else "● 网页护盾已开启"), p["green_fg"]
        else:
            state_txt, color = "● 网页护盾已暂停", p["warn_fg"]
        self.status_lbl.configure(text=state_txt, fg=color)
        self.toggle_btn.configure(text="暂停护盾" if enabled else "开启护盾")

        self.recent = list(app._web_recent)
        self.rows.delete(0, "end")
        if not self.recent:
            self.rows.insert("end", "暂无浏览器检测记录（切换浏览器网页或在首页输入 https:// 网址即可记录）")
            self.rows.itemconfigure(0, fg=p["dim"])
        else:
            for idx, item in enumerate(self.recent):
                stamp = datetime.fromtimestamp(item["time"]).strftime("%H:%M:%S")
                self.rows.insert("end", "%s  %-6s  %3d分  %s" % (stamp, item["label"], item["score"], item["host"]))
                self.rows.itemconfigure(idx, fg={"risk": p["red"], "warn": p["warn_fg"]}.get(item["level"], p["fg"]))

        names = sorted(whitelist_domains(app.cfg.get("web_guard_whitelist", ())))
        self.wl_title.configure(text="已信任白名单 (%d)" % len(names))
        self.wl_list.delete(0, "end")
        for host in names:
            self.wl_list.insert("end", host)

    def _toggle(self):
        self.app.toggle_web_guard()
        self.refresh()

    def _trust_selected(self):
        sel = self.rows.curselection()
        if sel and sel[0] < len(self.recent):
            if self.app.trust_web_guard_host(self.recent[sel[0]]["host"]):
                self.refresh()

    def _remove_whitelist(self):
        sel = self.wl_list.curselection()
        if not sel:
            return
        target = self.wl_list.get(sel[0])
        names = [h for h in sorted(whitelist_domains(self.app.cfg.get("web_guard_whitelist", ()))) if h != target]
        if self.app._save_config(dict(self.app.cfg, web_guard_whitelist=names)):
            self.app._update_web_guard()
            self.app.set_status("已从白名单移除 %s" % target, self.app.palette["muted"])
            self.refresh()


class HistoryTab:
    """内嵌查询历史视图。"""

    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
        self.visible = []
        self._build()

    def _build(self):
        app = self.app
        p = app.palette

        top = tk.Frame(self.frame, bg=p["bg"])
        top.pack(fill="x", pady=(2, 8))
        tk.Label(top, text="搜索", bg=p["bg"], fg=p["muted"], font=app.f_ui_s).pack(side="left")
        self.keyword = tk.StringVar(master=self.frame)
        holder = tk.Frame(top, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        holder.pack(side="left", fill="x", expand=True, padx=(8, 8))
        entry = tk.Entry(holder, textvariable=self.keyword, bg=p["card"], fg=p["fg"],
                         insertbackground=p["accent"], relief="flat", bd=0, font=app.f_ui_s)
        entry.pack(fill="x", padx=8, pady=4)
        button(top, "清空历史", self._clear, bg=p["card2"], fg=p["red"],
               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=3).pack(side="right")

        box = tk.Frame(self.frame, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        box.pack(fill="both", expand=True)
        sc = tk.Scrollbar(box, orient="vertical", width=10)
        sc.pack(side="right", fill="y")
        self.lb = tk.Listbox(box, bg=p["card"], fg=p["fg"], selectbackground=p["accent"],
                             selectforeground=p["accent_fg"], relief="flat", bd=0,
                             highlightthickness=0, font=app.f_mono, yscrollcommand=sc.set)
        self.lb.pack(side="left", fill="both", expand=True, padx=6, pady=6)
        sc.configure(command=self.lb.yview)
        self.lb.bind("<ButtonRelease-1>", self._pick)
        self.lb.bind("<Return>", self._pick)
        self.keyword.trace_add("write", lambda *_: self.refresh())

    def on_show(self):
        self.refresh()

    def refresh(self):
        self.lb.delete(0, "end")
        self.visible = filter_history(self.app.history, self.keyword.get())
        if not self.visible:
            self.lb.insert("end", "（没有匹配的查询记录）" if self.app.history else "（还没有查询记录）")
            return
        for item in self.visible:
            tag = "DNS" if item.get("kind") == "dns" else "IP "
            self.lb.insert("end", "[%s] %-22s  %s" % (tag, item.get("query", ""), item.get("summary", "")))

    def _pick(self, _event=None):
        sel = self.lb.curselection()
        if not sel or sel[0] >= len(self.visible):
            return
        q = self.visible[sel[0]]["query"]
        self.app.switch_tab("home")
        self.app.query_value(q)

    def _clear(self):
        if self.app._save_history([]):
            self.refresh()
            self.app.set_status("已清空查询历史", self.app.palette["muted"])


class SettingsTab:
    """内嵌设置 + 版本更新视图（彻底消灭更新弹窗套娃）。"""

    def __init__(self, app, parent):
        self.app = app
        self.frame = tk.Frame(parent, bg=app.palette["bg"])
        self.upd_state = {"info": app._latest_update, "checking": False, "download": None}
        self._stage_lock = threading.Lock()
        self._build()
        self.frame.bind("<Destroy>", self._on_destroy, add="+")

    def _on_destroy(self, event):
        if event.widget is self.frame:
            tr = self.upd_state["download"]
            if tr is not None:
                self._stop_download(tr)

    def _build(self):
        app = self.app
        p = app.palette

        # 底部固定保存栏（提示文字内嵌在按钮栏中间，彻底消除多余空白行）
        buttons = tk.Frame(self.frame, bg=p["bg"])
        buttons.pack(side="bottom", fill="x", pady=(6, 0))

        # 滚动设置区（把状态条放入滚动区顶部，释放约 80px 垂直可视空间）
        outer, self.canvas, body = make_scrollable(self.frame, p["bg"])
        outer.pack(fill="both", expand=True)

        status_card = _section_card(body, p)
        self.live_summary = tk.Label(status_card, text="", bg=p["card"], fg=p["muted"],
                                     font=app.f_tiny, anchor="w", justify="left", wraplength=480)
        self.live_summary.pack(fill="x")

        # --- 卡片 1：版本与内嵌更新（右侧按钮先 pack）---
        sec_upd = _section_card(body, p, "版本与自动更新")
        upd_top = tk.Frame(sec_upd, bg=p["card"])
        upd_top.pack(fill="x")
        self.check_upd_btn = button(upd_top, "检查更新", self.run_update_check, bg=p["card2"], fg=p["accent"],
                                    hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=2)
        self.check_upd_btn.pack(side="right")
        self.auto_update = tk.BooleanVar(master=self.frame, value=auto_check_update_enabled(app.cfg))
        tk.Checkbutton(
            upd_top, text="启动自动检查新版本（v%s）" % __version__, variable=self.auto_update,
            bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
            selectcolor=p["card2"], font=app.f_ui_s, highlightthickness=0, anchor="w",
        ).pack(side="left", fill="x", expand=True)

        self.upd_status_lbl = tk.Label(sec_upd, text="", bg=p["card"], fg=p["muted"],
                                       font=app.f_tiny, anchor="w")
        self.upd_status_lbl.pack(fill="x", pady=(4, 0))

        # 仅在发现新版本时原地展开的更新操作区（避免平时堆满无用灰按钮）
        self.upd_detail = tk.Frame(sec_upd, bg=p["card2"], highlightthickness=1, highlightbackground=p["line"])
        upd_inner = tk.Frame(self.upd_detail, bg=p["card2"])
        upd_inner.pack(fill="x", padx=10, pady=8)
        self.upd_notes = tk.Label(upd_inner, text="", bg=p["card2"], fg=p["fg"], font=app.f_tiny,
                                  justify="left", anchor="w", wraplength=460)
        self.upd_notes.pack(fill="x", pady=(0, 6))
        prog_bg = tk.Frame(upd_inner, bg=p["line"], height=4)
        prog_bg.pack(fill="x", pady=(0, 6))
        prog_bg.pack_propagate(False)
        self.upd_prog_fill = tk.Frame(prog_bg, bg=p["accent"], height=4)
        upd_btns = tk.Frame(upd_inner, bg=p["card2"])
        upd_btns.pack(fill="x")

        self.executable = running_executable()
        if self.executable:
            self.upd_install_btn = button(upd_btns, "一键更新并重启", lambda: self._download(install=True),
                                          bg=p["accent"], fg=p["accent_fg"], font=app.f_ui_s, padx=10, pady=3)
            self.upd_install_btn.pack(side="right")
            self.upd_dl_btn = button(upd_btns, "仅下载", lambda: self._download(install=False),
                                     bg=p["card"], fg=p["fg"], hover_bg=p["hover"], font=app.f_tiny, padx=8, pady=3)
            self.upd_dl_btn.pack(side="right", padx=(0, 6))
        else:
            self.upd_install_btn = None
            self.upd_dl_btn = button(upd_btns, "下载新版 EXE", lambda: self._download(install=False),
                                     bg=p["accent"], fg=p["accent_fg"], font=app.f_ui_s, padx=10, pady=3)
            self.upd_dl_btn.pack(side="right")

        self.upd_cancel_btn = button(upd_btns, "取消下载", self._cancel_download,
                                     bg=p["card"], fg=p["red"], font=app.f_tiny, padx=8, pady=3)
        button(upd_btns, "发布页", lambda: webbrowser.open((self.upd_state["info"] or {}).get("html_url") or RELEASES_PAGE),
               bg=p["card"], fg=p["muted"], hover_bg=p["hover"], font=app.f_tiny, padx=8, pady=3).pack(side="left")
        button(upd_btns, "忽略此版", self._ignore_version, bg=p["card"], fg=p["muted"],
               hover_bg=p["hover"], font=app.f_tiny, padx=8, pady=3).pack(side="left", padx=(6, 0))

        # --- 卡片 2：外观与常规交互 ---
        sec_ui = _section_card(body, p, "外观与常规交互")
        theme_grid = tk.Frame(sec_ui, bg=p["card"])
        theme_grid.pack(fill="x", pady=(0, 6))
        self.selected_theme = tk.StringVar(master=self.frame, value=theme_name(app.cfg))
        for idx, tid in enumerate(("midnight", "snow", "violet", "carbon")):
            theme_grid.columnconfigure(idx % 2, weight=1)
            tk.Radiobutton(
                theme_grid, text=THEMES[tid]["name"], variable=self.selected_theme, value=tid,
                bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
                selectcolor=p["card2"], font=app.f_ui_s, highlightthickness=0, anchor="w",
            ).grid(row=idx // 2, column=idx % 2, sticky="w", padx=(0, 8), pady=1)

        self.clipboard_hint = tk.BooleanVar(master=self.frame, value=app.cfg.get("clipboard_hint", True))
        self.global_hotkey = tk.BooleanVar(master=self.frame, value=global_hotkey_enabled(app.cfg))
        self.auto_shrink_orb = tk.BooleanVar(master=self.frame, value=auto_shrink_orb_enabled(app.cfg))
        self.close_to_tray = tk.BooleanVar(master=self.frame, value=close_to_tray_enabled(app.cfg))
        self.autostart_initial = is_autostart_enabled()
        self.autostart_min_initial = is_autostart_minimized() if self.autostart_initial else autostart_minimized_enabled(app.cfg)
        self.autostart_var = tk.BooleanVar(master=self.frame, value=self.autostart_initial)
        self.autostart_min_var = tk.BooleanVar(master=self.frame, value=self.autostart_min_initial)

        grid_ui = tk.Frame(sec_ui, bg=p["card"])
        grid_ui.pack(fill="x")
        grid_ui.columnconfigure(0, weight=1)
        grid_ui.columnconfigure(1, weight=1)
        self._autostart_min_chk = None
        for idx, (text, var, enabled) in enumerate((
            ("读取剪贴板提示", self.clipboard_hint, True),
            ("全局快捷键 (Ctrl+Alt+I)", self.global_hotkey, HOTKEY_SUPPORTED),
            ("失焦自动缩成悬浮球", self.auto_shrink_orb, True),
            ("关闭按钮(✕)藏到托盘", self.close_to_tray, TRAY_SUPPORTED),
            ("开机自动启动 PureIP", self.autostart_var, AUTOSTART_SUPPORTED),
            ("开机时静默隐藏到托盘", self.autostart_min_var, AUTOSTART_SUPPORTED and TRAY_SUPPORTED),
        )):
            chk = tk.Checkbutton(
                grid_ui, text=text, variable=var, bg=p["card"], fg=p["fg"],
                activebackground=p["card"], activeforeground=p["fg"], selectcolor=p["card2"],
                state="normal" if enabled else "disabled",
                font=app.f_ui_s, highlightthickness=0, anchor="w",
            )
            chk.grid(row=idx // 2, column=idx % 2, sticky="w", padx=(0, 8), pady=1)
            if text == "开机时静默隐藏到托盘":
                self._autostart_min_chk = chk

        self.autostart_var.trace_add("write", lambda *_: self._sync_autostart_state())
        self._sync_autostart_state()

        # --- 卡片 3：出口监控与网页安全护盾 ---
        sec_guard = _section_card(body, p, "出口监控与全浏览器网页护盾")
        self.auto_check_self = tk.BooleanVar(master=self.frame, value=auto_check_self_enabled(app.cfg))
        self.alert_on_risk = tk.BooleanVar(master=self.frame, value=alert_on_risk_enabled(app.cfg))
        self.web_guard = tk.BooleanVar(master=self.frame, value=web_guard_enabled(app.cfg))

        grid_g = tk.Frame(sec_guard, bg=p["card"])
        grid_g.pack(fill="x")
        grid_g.columnconfigure(0, weight=1)
        grid_g.columnconfigure(1, weight=1)
        for idx, (text, var, enabled) in enumerate((
            ("启动自动检测本机 IP", self.auto_check_self, True),
            ("出口变红时发送提醒", self.alert_on_risk, True),
            ("全浏览器网页安全护盾", self.web_guard, BROWSER_SUPPORTED),
        )):
            tk.Checkbutton(
                grid_g, text=text, variable=var, bg=p["card"], fg=p["fg"],
                activebackground=p["card"], activeforeground=p["fg"], selectcolor=p["card2"],
                state="normal" if enabled else "disabled",
                font=app.f_ui_s, highlightthickness=0, anchor="w",
            ).grid(row=idx // 2, column=idx % 2, sticky="w", padx=(0, 8), pady=1)

        int_row = tk.Frame(sec_guard, bg=p["card"])
        int_row.pack(fill="x", pady=(5, 0))
        tk.Label(int_row, text="定时巡检：", bg=p["card"], fg=p["muted"], font=app.f_ui_s).pack(side="left")
        self.monitor_interval = tk.IntVar(master=self.frame, value=monitor_interval_seconds(app.cfg))
        for label, secs in (("关闭", 0), ("1 分钟", 60), ("5 分钟", 300), ("15 分钟", 900)):
            tk.Radiobutton(
                int_row, text=label, variable=self.monitor_interval, value=secs,
                bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
                selectcolor=p["card2"], font=app.f_ui_s, highlightthickness=0,
            ).pack(side="left", padx=(3, 2))

        # --- 卡片 4：数据源（可选 API Key）与缓存 ---
        sec_api = _section_card(body, p, "数据源（免 Key 即可用）与缓存")
        tk.Label(
            sec_api,
            text="免 Key 已支持多源评分、官方 Tor 库与 100 IP 极速扫描；填入免费 dklyIPdatabase Key 可补充威胁/滥用细分标签。",
            bg=p["card"], fg=p["dim"], font=app.f_tiny, justify="left", wraplength=480, anchor="w",
        ).pack(fill="x")
        key_row = tk.Frame(sec_api, bg=p["card"])
        key_row.pack(fill="x", pady=(6, 0))
        self.key_entry = tk.Entry(key_row, bg=p["card2"], fg=p["fg"], insertbackground=p["accent"],
                                  relief="flat", font=app.f_mono, width=1,
                                  highlightthickness=1, highlightbackground=p["line"])
        self.key_entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.key_entry.insert(0, app.cfg.get("api_key") or "")
        self.test_btn = button(key_row, "测试", self._test_key, bg=p["card2"], fg=p["fg"],
                               hover_bg=p["hover"], font=app.f_ui_s, padx=10, pady=3)
        self.test_btn.pack(side="left", padx=(6, 0))
        button(key_row, "清缓存", self._clear_cache, bg=p["card2"], fg=p["muted"],
               hover_bg=p["hover"], font=app.f_ui_s, padx=8, pady=3).pack(side="left", padx=(6, 0))

        # 底部操作栏（左右按钮先 pack，中间提示文字自适应填充）
        button(buttons, "恢复默认", self.reset_defaults, bg=p["card2"], fg=p["muted"],
               hover_bg=p["hover"], font=app.f_ui_s, padx=12, pady=4).pack(side="left")
        button(buttons, "保存", self.save, bg=p["accent"], fg=p["accent_fg"],
               hover_bg=p["accent_hover"], font=app.f_ui_b, padx=20, pady=4).pack(side="right")
        self.notice = tk.Label(buttons, text="", bg=p["bg"], fg=p["muted"], font=app.f_tiny, anchor="w")
        self.notice.pack(side="left", fill="x", expand=True, padx=(8, 8))

        # 底部适度留白防末行贴边
        tk.Frame(body, bg=p["bg"], height=8).pack(fill="x")

        self.refresh_summary()
        self._render_update_area()

    def on_show(self):
        self.selected_theme.set(theme_name(self.app.cfg))
        self.refresh_summary()
        if self.app._latest_update is not None:
            self.upd_state["info"] = self.app._latest_update
        self._render_update_area()

    def _sync_autostart_state(self):
        if self._autostart_min_chk is not None and AUTOSTART_SUPPORTED and TRAY_SUPPORTED:
            self._autostart_min_chk.configure(state="normal" if self.autostart_var.get() else "disabled")

    def refresh_summary(self):
        app = self.app
        mode_txt = "带 Key 模式" if (app.cfg.get("api_key") or "").strip() else "免 Key 极速模式"
        hk_txt = "快捷键已启用" if (HOTKEY_SUPPORTED and global_hotkey_enabled(app.cfg)) else "快捷键已关闭"
        guard_txt = ("护盾运行中" if app._web_monitor.active else "护盾已开启") if (
            BROWSER_SUPPORTED and web_guard_enabled(app.cfg)) else "护盾已暂停"
        if AUTOSTART_SUPPORTED and is_autostart_enabled():
            auto_txt = "开机自启：静默托盘" if is_autostart_minimized() else "开机自启：开"
        else:
            auto_txt = "开机自启：关"
        wl_cnt = len(whitelist_domains(app.cfg.get("web_guard_whitelist", ())))
        self.live_summary.configure(
            text="当前状态：%s · %s · %s（白名单 %d）· %s · v%s" % (
                mode_txt, hk_txt, guard_txt, wl_cnt, auto_txt, __version__
            )
        )

    def _render_update_area(self):
        p = self.app.palette
        info = self.upd_state.get("info")
        if info is None:
            self.upd_status_lbl.configure(text="当前版本 v%s · 点击右侧「检查更新」查看是否有新版" % __version__, fg=p["dim"])
            self.upd_detail.pack_forget()
            return
        if info.get("has_update"):
            self.upd_status_lbl.configure(
                text="发现新版本 PureIP v%s（当前 v%s）" % (info["latest"], info["current"]), fg=p["green_fg"])
            notes_txt = clip((info.get("notes") or "点击下方按钮一键更新或下载新版安装包。").strip(), 220)
            self.upd_notes.configure(text=notes_txt)
            if not self.upd_detail.winfo_ismapped():
                self.upd_detail.pack(fill="x", pady=(6, 0))
        else:
            self.upd_status_lbl.configure(text="当前已是最新版本（v%s）" % info["current"], fg=p["accent"])
            self.upd_detail.pack_forget()

    def run_update_check(self):
        if self.upd_state["checking"] or self.upd_state["download"]:
            return
        p = self.app.palette
        self.upd_state["checking"] = True
        self.check_upd_btn.configure(state="disabled", text="检查中…")
        self.upd_status_lbl.configure(text="正在连接 GitHub Releases 检查更新…", fg=p["accent"])

        def done(info, error):
            self.upd_state["checking"] = False
            self.check_upd_btn.configure(state="normal", text="检查更新")
            if error is not None:
                msg = str(error) if isinstance(error, UpdateError) else "检查更新失败：%s" % error
                self.upd_status_lbl.configure(text=msg, fg=p["red"])
                return
            self.upd_state["info"] = info
            if info.get("has_update"):
                self.app._latest_update = info
                self.app._show_update_badge(info)
            else:
                self.app._show_update_badge(None)
            self._render_update_area()

        run_background(self.app.root, self.frame, check_for_update, done)

    def _cancel_download(self):
        tr = self.upd_state.get("download")
        if tr is not None:
            self._stop_download(tr)
            self.upd_status_lbl.configure(text="正在取消下载…", fg=self.app.palette["muted"])

    def _stop_download(self, tr):
        with self._stage_lock:
            tr["cancel"].set()
            staged, tr["stage"] = tr["stage"], None
        discard_update_file(staged)
        if tr["timer"] is not None:
            self.frame.after_cancel(tr["timer"])
            tr["timer"] = None

    def _ignore_version(self):
        info = self.upd_state.get("info")
        if info and info.get("latest"):
            self.app._save_config(dict(self.app.cfg, ignored_update_version=info["latest"]))
            self.app._latest_update = None
            self.upd_state["info"] = None
            self.app._show_update_badge(None)
            self.upd_detail.pack_forget()
            self.upd_status_lbl.configure(text="已忽略 v%s 更新提示" % info["latest"], fg=self.app.palette["muted"])

    def _download(self, *, install=False):
        info = self.upd_state.get("info")
        if not info or not info.get("download_url") or self.upd_state["download"]:
            return
        p = self.app.palette
        path = None
        if not install:
            default_dir = os.path.dirname(self.executable) if self.executable else None
            path = filedialog.asksaveasfilename(
                parent=self.app.root, title="保存新版 PureIP", initialdir=default_dir,
                initialfile="PureIP-v%s.exe" % info["latest"], defaultextension=".exe",
                filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
            )
            if not path:
                return
        tr = {"cancel": threading.Event(), "progress": None, "stage": None, "timer": None}
        self.upd_state["download"] = tr
        self.check_upd_btn.configure(state="disabled")
        self.upd_dl_btn.configure(state="disabled")
        if self.upd_install_btn is not None:
            self.upd_install_btn.configure(state="disabled")
        self.upd_cancel_btn.pack(side="left", padx=(6, 0))
        self.upd_status_lbl.configure(text="正在下载 v%s…" % info["latest"], fg=p["accent"])

        def tick():
            tr["timer"] = None
            if not self.frame.winfo_exists() or tr["cancel"].is_set():
                return
            if tr["progress"] is not None:
                d, t = tr["progress"]
                if t > 0:
                    self.upd_prog_fill.place(x=0, y=0, relwidth=min(1.0, d / float(t)), relheight=1.0)
                    self.upd_status_lbl.configure(
                        text="正在下载 v%s… %.1f / %.1f MB" % (info["latest"], d / 1048576.0, t / 1048576.0),
                        fg=p["accent"])
            tr["timer"] = self.frame.after(100, tick)

        def work():
            opts = {"progress_cb": lambda d, t: tr.__setitem__("progress", (d, t)),
                    "cancel_event": tr["cancel"], "checksum_required": bool(info.get("checksum_required"))}
            if not install:
                return download_release_asset(info["download_url"], path, **opts)
            staged = stage_release_asset(info["download_url"], self.executable, **opts)
            with self._stage_lock:
                if not tr["cancel"].is_set():
                    tr["stage"] = staged
                    return staged
            discard_update_file(staged)
            raise UpdateCancelled("已取消下载")

        def done(saved_path, error):
            if tr["timer"] is not None:
                try:
                    self.frame.after_cancel(tr["timer"])
                except tk.TclError:
                    pass
            self.upd_state["download"] = None
            self.upd_prog_fill.place_forget()
            self.upd_cancel_btn.pack_forget()
            self.check_upd_btn.configure(state="normal")
            self.upd_dl_btn.configure(state="normal")
            if self.upd_install_btn is not None:
                self.upd_install_btn.configure(state="normal")
            if isinstance(error, UpdateCancelled) or (tr["cancel"].is_set() and (error or install)):
                self.upd_status_lbl.configure(text="已取消下载", fg=p["muted"])
                return
            if error is not None:
                if install and isinstance(error, UpdateDestinationError):
                    self.upd_status_lbl.configure(text="当前目录不可写，请另存安装包", fg=p["warn_fg"])
                    self._download(install=False)
                    return
                self.upd_status_lbl.configure(text=str(error), fg=p["red"])
                return
            if install:
                try:
                    launch_windows_update(self.executable, saved_path)
                except (UpdateError, UpdateDestinationError) as exc:
                    discard_update_file(saved_path)
                    self.upd_status_lbl.configure(text=str(exc), fg=p["red"])
                    return
                self.app.quit()
                return
            self.upd_status_lbl.configure(text="已下载并校验完成：%s" % clip(saved_path, 46), fg=p["green_fg"])
            if sys.platform == "win32":
                try:
                    os.startfile(os.path.dirname(os.path.abspath(saved_path)))
                except OSError:
                    pass

        tr["timer"] = self.frame.after(100, tick)
        run_background(self.app.root, self.frame, work, done, daemon=False)

    def _test_key(self):
        p = self.app.palette
        key = self.key_entry.get().strip()
        if not key:
            self.notice.configure(text="请先输入 API key（不填也可直接使用免 Key 模式）", fg=p["warn_fg"])
            return
        self.test_btn.configure(state="disabled")
        self.notice.configure(text="正在测试 API Key…", fg=p["accent"])

        def done(_res, error):
            self.test_btn.configure(state="normal")
            if error is None:
                self.notice.configure(text="API Key 有效，点击「保存」即可启用", fg=p["green_fg"])
            else:
                code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                self.notice.configure(text="测试失败 · %s" % code, fg=p["red"])

        run_background(self.app.root, self.frame, lambda: lookup_ip("8.8.8.8", key), done)

    def _clear_cache(self):
        clear_cache()
        self.notice.configure(text="已清空 10 分钟查询缓存，下次查询将实时拉取最新数据", fg=self.app.palette["green_fg"])

    def reset_defaults(self):
        self.selected_theme.set("midnight")
        self.clipboard_hint.set(True)
        self.global_hotkey.set(True)
        self.auto_shrink_orb.set(True)
        self.close_to_tray.set(False)
        self.auto_check_self.set(True)
        self.alert_on_risk.set(True)
        self.web_guard.set(True)
        self.monitor_interval.set(0)
        self.auto_update.set(True)
        self.autostart_min_var.set(True)
        self.notice.configure(text="已恢复推荐默认选项（保留 API Key），点击「保存」生效", fg=self.app.palette["accent"])

    def save(self):
        app = self.app
        p = app.palette
        new_key = self.key_entry.get().strip()
        old_key = app.cfg.get("api_key") or ""
        new_theme = self.selected_theme.get()
        cfg = dict(
            app.cfg,
            api_key=new_key,
            theme=new_theme,
            clipboard_hint=self.clipboard_hint.get(),
            global_hotkey=self.global_hotkey.get(),
            auto_check_self=self.auto_check_self.get(),
            auto_shrink_orb=self.auto_shrink_orb.get(),
            alert_on_risk=self.alert_on_risk.get(),
            close_to_tray=self.close_to_tray.get(),
            monitor_interval=self.monitor_interval.get(),
            web_guard_enabled=self.web_guard.get(),
            auto_check_update=self.auto_update.get(),
            autostart_minimized=self.autostart_min_var.get(),
        )
        cfg.pop(KEY_DECRYPT_FAILED, None)
        autostart_note = ""
        if AUTOSTART_SUPPORTED and (
            self.autostart_var.get() != self.autostart_initial
            or (self.autostart_var.get() and self.autostart_min_var.get() != self.autostart_min_initial)
        ):
            ok = set_autostart(self.autostart_var.get(), minimized=self.autostart_min_var.get())
            if ok:
                self.autostart_initial = self.autostart_var.get()
                self.autostart_min_initial = self.autostart_min_var.get()
                if not self.autostart_var.get():
                    autostart_note = " · 自启已关"
                elif self.autostart_min_var.get():
                    autostart_note = " · 自启已开(静默托盘)"
                else:
                    autostart_note = " · 自启已开"
            else:
                autostart_note = " · 自启设置失败"

        if app._save_config(cfg):
            if new_key != old_key:
                clear_cache()
            if not cfg["clipboard_hint"]:
                app._clear_clipboard_hint()
            app._update_mode_hint()
            app._update_global_hotkey()
            app._update_web_guard()
            app._schedule_monitor()
            app.set_theme(new_theme)
            if "已被占用" not in app.status.cget("text"):
                confirm = ["设置已保存"]
                if cfg["monitor_interval"]:
                    confirm.append("巡检 %d 分钟" % (cfg["monitor_interval"] // 60))
                if BROWSER_SUPPORTED:
                    confirm.append("护盾开" if cfg["web_guard_enabled"] else "护盾关")
                msg = " · ".join(confirm) + autostart_note
                app.set_status(msg, app.palette["green_fg"])
                if self.notice.winfo_exists():
                    self.notice.configure(text="")
            if self.live_summary.winfo_exists():
                self.refresh_summary()
        else:
            self.notice.configure(text="配置保存失败", fg=p["red"])
