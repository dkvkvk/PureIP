import os
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from tkinter import filedialog, messagebox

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
from ..status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from ..updater import (RELEASES_PAGE, UpdateCancelled, UpdateDestinationError, UpdateError,
                       check_for_update, discard_update_file, download_release_asset, launch_windows_update,
                       running_executable, stage_release_asset)
from ..validate import parse_bulk_input
from ..web_guard import whitelist_domains
from ..win_browser_monitor import SUPPORTED as BROWSER_SUPPORTED
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED
from ..win_tray import SUPPORTED as TRAY_SUPPORTED
from .geometry import screen_bounds
from .onboarding import open_onboarding_dialog
from .theme import THEMES
from .widgets import button, run_background, set_icon


class Dialogs:
    def _dialog_card(self, parent):
        p = self.palette
        frame = tk.Frame(parent, bg=p["card"], highlightthickness=1,
                         highlightbackground=p["line"])
        frame.pack(fill="both", expand=True, padx=16)
        return frame

    def _make_dialog(self, title, size, offset):
        existing = self._dialogs.get(title)
        if existing is not None:
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return None

        p = self.palette
        win = tk.Toplevel(self.root)
        self._dialogs[title] = win
        win.title(title)
        win.configure(bg=p["bg"])
        win.attributes("-topmost", self.topmost)
        win.resizable(False, False)
        set_icon(win)

        def place():
            if not win.winfo_exists():
                return
            self.root.update_idletasks()
            left, top, right, bottom = screen_bounds(self.root)
            width, height = size or (win.winfo_reqwidth(), win.winfo_reqheight())
            x = max(left, min(self.root.winfo_x() + offset[0], right - width))
            y = max(top, min(self.root.winfo_y() + offset[1], bottom - height))
            dimensions = "%dx%d" % (width, height) if size else ""
            win.geometry(dimensions + "+%d+%d" % (x, y))

        def close(event):
            if event.widget is win:
                self._dialogs.pop(title, None)

        self.root.after_idle(place)
        win.bind("<Destroy>", close)
        win.bind("<Escape>", lambda e: win.destroy())
        return win

    def open_guide(self):
        open_onboarding_dialog(self)

    def open_diagnostics(self):
        """环境体检：0–100 风险评分、扣分明细、环境/泄漏检测与 AI 服务连通测速。"""
        left, top, right, bottom = screen_bounds(self.root)
        width, height = min(620, right - left - 16), min(650, bottom - top - 20)
        win = self._make_dialog("环境体检", (width, height), (16, 20))
        if win is None:
            return
        p = self.palette

        foot = tk.Frame(win, bg=p["bg"])
        foot.pack(side="bottom", fill="x", padx=16, pady=(8, 12))

        egress_info = None
        env = {}
        risk = None
        reputation = None
        probe_results = []

        # 顶部风险评分头 + 进度条
        head = tk.Frame(win, bg=p["bg"])
        head.pack(fill="x", padx=16, pady=(12, 4))
        tk.Label(head, text="PureIP · 环境体检", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(side="left")
        score_label = tk.Label(head, bg=p["bg"], font=self.f_ui_b, anchor="e")
        score_label.pack(side="right")

        # 风险分可视化进度条
        bar_bg = tk.Frame(win, bg=p["card2"], height=6)
        bar_bg.pack(fill="x", padx=16, pady=(0, 8))
        bar_bg.pack_propagate(False)
        bar_fill = tk.Frame(bar_bg, height=6)
        source_label = tk.Label(win, bg=p["bg"], fg=p["muted"], font=self.f_ui_s, anchor="w")
        source_label.pack(fill="x", padx=16, pady=(0, 4))

        scroll_area = tk.Frame(win, bg=p["bg"])
        scroll_area.pack(fill="both", expand=True, padx=16)
        canvas = tk.Canvas(scroll_area, bg=p["bg"], highlightthickness=0)
        scrollbar = tk.Scrollbar(scroll_area, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        content = tk.Frame(canvas, bg=p["bg"])
        body_window = canvas.create_window(0, 0, window=content, anchor="nw")
        content.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(body_window, width=event.width))
        win.bind("<MouseWheel>", lambda event: canvas.yview_scroll(-event.delta // 120, "units"))
        win.bind("<Button-4>", lambda _: canvas.yview_scroll(-1, "units"))
        win.bind("<Button-5>", lambda _: canvas.yview_scroll(1, "units"))

        def section(title):
            card = tk.Frame(content, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
            card.pack(fill="x", pady=(0, 8))
            body = tk.Frame(card, bg=p["card"])
            body.pack(fill="x", padx=12, pady=8)
            tk.Label(body, text=title, bg=p["card"], fg=p["fg"], font=self.f_ui_b,
                     anchor="w").pack(fill="x", pady=(0, 4))
            return body

        def status_color(st):
            if st == STATUS_CLEAN or st is True:
                return p["green_fg"]
            if st == STATUS_WARN or st is False:
                return p["warn_fg"]
            if st == STATUS_RISK:
                return p["red"]
            return p["muted"]

        def env_row(parent, label):
            r = tk.Frame(parent, bg=p["card"])
            r.pack(fill="x", pady=2)
            tk.Label(r, text=label, bg=p["card"], fg=p["dim"], font=self.f_ui_s,
                     width=12, anchor="nw").pack(side="left", fill="y")
            value = tk.Label(r, bg=p["card"], font=self.f_ui_s,
                             anchor="w", justify="left", wraplength=max(100, width - 194))
            value.pack(side="left", fill="x", expand=True)
            return value

        profile = section("IP 画像与信誉")
        egress_label = env_row(profile, "当前出口")
        ptr_label = env_row(profile, "PTR 反向解析")
        native_label = env_row(profile, "原生判定")
        signals_label = env_row(profile, "多源风险信号")
        dnsbl_label = env_row(profile, "DNSBL 黑名单")
        environment = section("环境与泄漏")
        tz_label = env_row(environment, "时区比对")
        locale_label = env_row(environment, "系统语言")
        dual_label = env_row(environment, "双栈泄漏")
        dns_label = env_row(environment, "DNS 出口")
        reasons_label = env_row(section("五维扣分明细"), "维度与得分")

        def profile_details():
            address = egress_info or {}
            parts = [address.get("cc") or reputation["cc"] or "?", reputation["line_label"]]
            if reputation["provider"]:
                parts.append(reputation["provider"])
            ip_line = "%s (%s)" % (address.get("ip") or "—", " · ".join(parts))
            names = {"datacenter": "机房特征", "residential": "住宅/移动特征",
                     "unknown": "特征未知", "none": "无可用 PTR"}
            ptr = reputation["ptr"]
            ptr_type = names[reputation["ptr_type"]]
            ptr_text = "%s · %s" % (ptr, ptr_type) if ptr else ptr_type
            flags = []
            for flag, label in SIGNALS.items():
                data = reputation["signals"][flag]
                if data["reported"]:
                    flags.append("%s (%d/%d)" % (label, data["hits"], data["reported"]))
                elif flag in ("hosting", "vpn", "proxy", "tor"):
                    flags.append("%s 未知" % label)
            if reputation["is_datacenter"] and not reputation["signals"]["hosting"]["hits"]:
                flags.append("本地 PTR 命中机房特征")
            abuse = reputation["abuser_score"]
            abuse_text = "滥用分 " + abuse["label"] if abuse else "滥用分 未提供"
            if abuse and abuse["value"]:
                abuse_text += " (" + abuse["value"] + ")"
            return ip_line, ptr_text, " · ".join([*flags, abuse_text])

        def dimension_lines():
            if not risk:
                return ["待获取本机出口"]
            lines = []
            for dim in risk["dimensions"].values():
                prefix = "%s %d/%d" % (dim["label"], dim["score"], dim["cap"])
                items = ["%s (+%d%s)" % (
                    item["label"], item["points"],
                    "，计 +%d" % item["applied"] if item["applied"] != item["points"] else ""
                ) for item in dim["items"]]
                lines.append(prefix + (" · " + "；".join(items) if items else ""))
            if sum(dim["score"] for dim in risk["dimensions"].values()) > 100:
                lines.append("综合分按 100 分封顶")
            return lines

        def refresh_environment():
            sources_text = "多源验证：%d/%d 源" % (reputation["sources_ok"], reputation["sources_total"])
            if reputation["sources"]:
                sources_text += " · " + " / ".join(reputation["sources"])
            source_label.configure(text=sources_text)
            if egress_info:
                ip_line, ptr_text, signals_text = profile_details()
                egress_label.configure(text=ip_line, fg=p["fg"])
                ptr_label.configure(text=ptr_text, fg=p["muted"])
                signals_label.configure(text=signals_text, fg=p["fg"])
            else:
                egress_label.configure(text="请先在主窗口点「本机」检测出口", fg=p["muted"])
                ptr_label.configure(text="待获取出口", fg=p["muted"])
                signals_label.configure(text="待获取出口", fg=p["muted"])
            dnsbl = reputation["dnsbl"]
            dnsbl_label.configure(text=dnsbl["detail"], fg=p["warn_fg"] if dnsbl["hits"] else p["muted"])
            native_label.configure(text=env["native_detail"], fg=status_color(env["native_status"]))
            tz_label.configure(text=env["tz_detail"], fg=status_color(env["tz_match"]))
            locale_label.configure(text=env["locale_detail"],
                                   fg=p["warn_fg"] if env["locale_warn"] else p["green_fg"])
            dual_label.configure(text=env["dual_stack_detail"], fg=status_color(env["dual_stack_status"]))
            dns_label.configure(text=env["dns_leak_detail"], fg=status_color(env["dns_leak_status"]))
            if risk is None:
                score_label.configure(text="尚未检测本机出口", fg=p["dim"])
                bar_fill.place_forget()
            else:
                color = status_color(risk["level"])
                score_label.configure(text="风险分 %d/100 · %s" % (risk["score"], risk["label"]), fg=color)
                ratio = max(0.03, min(1.0, risk["score"] / 100.0))
                bar_fill.configure(bg=color)
                bar_fill.place(relx=0, rely=0, relwidth=ratio, relheight=1)
            reasons_label.configure(text="\n".join(dimension_lines()),
                                    fg=p["warn_fg"] if risk and risk["reasons"] else p["muted"])

        # 2. AI & 常用服务连通性测速卡片
        probe_card = tk.Frame(content, bg=p["card"], highlightthickness=1,
                              highlightbackground=p["line"])
        probe_card.pack(fill="x", pady=(0, 4))
        probe_head = tk.Frame(probe_card, bg=p["card"])
        probe_head.pack(fill="x", padx=12, pady=(8, 4))
        tk.Label(probe_head, text="AI 与常用服务连通性", bg=p["card"], fg=p["fg"],
                 font=self.f_ui_b).pack(side="left")
        probe_status = tk.Label(probe_head, text="测速中…", bg=p["card"], fg=p["accent"],
                                font=self.f_tiny)
        probe_status.pack(side="right")

        probe_rows = {}
        list_frame = tk.Frame(probe_card, bg=p["card"])
        list_frame.pack(fill="x", padx=12, pady=(0, 8))
        for name, _url in PROBE_SERVICES:
            r = tk.Frame(list_frame, bg=p["card"])
            r.pack(fill="x", pady=2)
            dot = tk.Label(r, text="●", bg=p["card"], fg=p["dim"], font=self.f_tiny)
            dot.pack(side="left", padx=(0, 6))
            tk.Label(r, text=name, bg=p["card"], fg=p["fg"], font=self.f_mono,
                     width=9, anchor="w").pack(side="left")
            val = tk.Label(r, text="等待测速…", bg=p["card"], fg=p["dim"],
                           font=self.f_ui_s, anchor="w")
            val.pack(side="left", fill="x", expand=True)
            probe_rows[name] = (dot, val)

        def copy_report():
            lines = ["PureIP 环境体检报告"]
            if risk is not None:
                lines.append("综合风险分：%d/100 (%s)" % (risk["score"], risk["label"]))
                lines.append("扣分项：%s" % ("；".join(risk["reasons"]) or "无"))
            else:
                lines.append("综合风险分：未获取本机出口")
            if egress_info:
                ip_line, ptr_text, signals_text = profile_details()
                lines.extend(("当前出口：" + ip_line, "PTR 反向解析：" + ptr_text,
                              "多源风险信号（命中/有字段的源）：" + signals_text))
                hosting_inferred = reputation["signals"]["hosting"]["inferred"]
                if hosting_inferred:
                    lines.append("ASN／组织／PTR 机房佐证：" + " / ".join(hosting_inferred))
                for flag, label in SIGNALS.items():
                    matched = reputation["signals"][flag]["sources"]
                    if matched:
                        lines.append("  %s命中源：%s" % (label, " / ".join(matched)))
            else:
                lines.append("当前出口：未检测")
            lines.append("多源验证：%d/%d 源 · %s" % (
                reputation["sources_ok"], reputation["sources_total"], " / ".join(reputation["sources"]) or "无"))
            pending = [name for name in SOURCES if name not in reputation["sources"]]
            if pending:
                lines.append("未取得数据的源：" + " / ".join(pending))
            dnsbl = reputation["dnsbl"]
            lines.append("DNSBL：%s" % dnsbl["detail"])
            lines.extend("  %s：%s" % (name, "、".join(codes)) for name, codes in dnsbl["answers"].items())
            lines.extend("  " + item for item in dnsbl["skipped"])
            lines.append("时区比对：%s" % env["tz_detail"])
            lines.append("系统语言：%s" % env["locale_detail"])
            lines.append("原生判定：%s" % env["native_detail"])
            lines.append("双栈泄漏：%s" % env["dual_stack_detail"])
            lines.append("DNS 出口：%s" % env["dns_leak_detail"])
            lines.extend(["", "五维扣分明细", *dimension_lines(), "", "AI 与常用服务实测"])
            for item in probe_results:
                lines.append("%s：%s" % (item["name"], item["summary"]))
            self._clipboard("\n".join(lines))

        def run_checks(use_cache=False):
            nonlocal egress_info, env, risk, reputation
            egress_info = (self._egress or {}).get("info")
            if (egress_info is None and self.last_result and self.last_result.get("kind") == "ip"
                    and self.last_result.get("self_check")):
                egress_info = self.last_result.get("data")
            ip_info = egress_info
            api_key = self.cfg.get("api_key") or None
            env = check_environment(ip_info)
            reputation = (ip_info or {}).get("reputation") or build_reputation(ip_info)
            completed = (ip_info or {}).get("diagnostics") or {}
            risk = (completed.get("risk") or compute_risk_score(ip_info, env, reputation)) if ip_info else None
            refresh_environment()
            probe_results.clear()
            copy_btn.configure(state="disabled")
            retest_btn.configure(state="disabled", text="体检中…")
            probe_status.configure(text="并发检测中…", fg=p["accent"])
            for dot, val in probe_rows.values():
                dot.configure(fg=p["accent"])
                val.configure(text="检测中…", fg=p["muted"])

            def done(result, error):
                nonlocal env, risk, reputation
                current = (self._egress or {}).get("info")
                if current is not None and current is not ip_info:
                    run_checks(use_cache=True)
                    return
                copy_btn.configure(state="normal")
                retest_btn.configure(state="normal", text="重新体检")
                if error is not None:
                    for field in ("native", "dual_stack", "dns_leak"):
                        env[field + "_detail"] = "检测未完成"
                    probe_status.configure(text="体检未完成", fg=p["red"])
                    probe_results[:] = [
                        {"name": name, "summary": "检测未完成", "status": None} for name in probe_rows
                    ]
                else:
                    env = result["env"]
                    reputation = result["reputation"]
                    risk = result["risk"] if ip_info else None
                    probe_results[:] = result["probes"]
                    if ip_info:
                        self._refresh_ip_assessment(ip_info, reputation, result)
                    ok_cnt = sum(1 for item in probe_results if item["status"] == STATUS_CLEAN)
                    probe_status.configure(text="%d / %d 可用" % (ok_cnt, len(probe_results)),
                                           fg=p["green_fg"] if ok_cnt == len(probe_results) else p["warn_fg"])
                refresh_environment()
                for item in probe_results:
                    dot, val = probe_rows[item["name"]]
                    c = status_color(item["status"])
                    dot.configure(fg=c)
                    val.configure(text=item["summary"], fg=c)

            run_background(self.root, win, lambda: run_full_diagnostics(ip_info, api_key, use_cache=use_cache), done)

        copy_btn = button(foot, "复制报告", copy_report, bg=p["card2"], fg=p["muted"],
                          font=self.f_ui_s, padx=10, pady=4)
        copy_btn.pack(side="left")
        retest_btn = button(foot, "重新体检", run_checks, bg=p["accent"], fg=p["accent_fg"],
                            font=self.f_ui_b, padx=12, pady=4)
        retest_btn.pack(side="right")
        run_checks(use_cache=True)

    def open_bulk(self):
        left, top, right, bottom = screen_bounds(self.root)
        width = min(720, right - left - 16)
        height = min(590, bottom - top - 24)
        win = self._make_dialog("日志风险扫描", (width, height), (-80, 16))
        if win is None:
            return
        p = self.palette

        # 底部按钮栏优先 pack，防止高分屏裁切
        btnbar = tk.Frame(win, bg=p["bg"])
        btnbar.pack(side="bottom", fill="x", padx=16, pady=(6, 14))

        # 顶部标题 + 导入日志文件
        head = tk.Frame(win, bg=p["bg"])
        head.pack(fill="x", padx=16, pady=(12, 2))
        tk.Label(head, text="PureIP · 入站日志风险扫描", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(side="left")

        tk.Label(
            win,
            text="粘贴日志或 IP 列表。免 Key 支持 %d IP 一次批量查询及官方 Tor 库，双击结果可深度复核。" % SCAN_LIMIT,
            bg=p["bg"], fg=p["dim"], font=self.f_tiny, anchor="w",
            justify="left", wraplength=max(160, width - 40),
        ).pack(fill="x", padx=16, pady=(0, 6))

        entry = tk.Text(win, bg=p["card2"], fg=p["fg"], insertbackground=p["accent"], relief="flat",
                        font=self.f_mono, height=4, highlightthickness=1,
                        highlightbackground=p["line"])
        entry.pack(fill="x", padx=16, pady=(0, 6))
        entry.focus_set()

        # 选项行
        opts = tk.Frame(win, bg=p["bg"])
        opts.pack(fill="x", padx=16, pady=(0, 6))
        extract_mode = tk.BooleanVar(master=win, value=True)
        skip_local = tk.BooleanVar(master=win, value=True)
        for text, var in (("从日志文本提取 IP（统计频次）", extract_mode), ("忽略内网/回环 IP", skip_local)):
            tk.Checkbutton(
                opts, text=text, variable=var, bg=p["bg"], fg=p["fg"],
                activebackground=p["bg"], activeforeground=p["fg"], selectcolor=p["card2"],
                font=self.f_ui_s, highlightthickness=0,
            ).pack(side="left", padx=(0, 14))

        # 进度条
        prog_bg = tk.Frame(win, bg=p["card2"], height=4)
        prog_bg.pack(fill="x", padx=16, pady=(0, 6))
        prog_bg.pack_propagate(False)
        prog_fill = tk.Frame(prog_bg, bg=p["accent"], height=4)

        # 汇总条 + 筛选标签
        summary_bar = tk.Frame(win, bg=p["bg"])
        summary_bar.pack(fill="x", padx=16, pady=(0, 6))
        summary_label = tk.Label(summary_bar, text="就绪 · 支持直接粘贴日志或点击右上角导入文件",
                                 bg=p["bg"], fg=p["muted"], font=self.f_ui_s, anchor="w")
        summary_label.pack(side="left", fill="x", expand=True)

        filter_bar = tk.Frame(win, bg=p["bg"])
        filter_bar.pack(fill="x", padx=16, pady=(0, 6))
        active_filter = ["all"]
        filter_buttons = {}

        # 结果区
        cols = tk.Frame(win, bg=p["bg"])
        cols.pack(fill="both", expand=True, padx=16)

        result = tk.Text(cols, bg=p["card"], fg=p["fg"], font=self.f_mono, relief="flat", bd=0,
                         highlightthickness=1, highlightbackground=p["line"], wrap="none",
                         width=1, height=1, cursor="arrow")
        scroll_y = tk.Scrollbar(cols, command=result.yview, bg=p["card2"], troughcolor=p["card"], width=10)
        scroll_x = tk.Scrollbar(cols, orient="horizontal", command=result.xview,
                                bg=p["card2"], troughcolor=p["card"], width=10)
        scroll_y.pack(side="right", fill="y")
        scroll_x.pack(side="bottom", fill="x")
        result.pack(side="left", fill="both", expand=True)
        result.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set, state="disabled")
        result.tag_configure("risk", foreground=p["red"])
        result.tag_configure("warn", foreground=p["warn_fg"])
        result.tag_configure("clean", foreground=p["green_fg"])
        result.tag_configure("err", foreground=p["red"])
        result.tag_configure("muted", foreground=p["dim"])
        result.tag_configure("head", foreground=p["muted"])

        last_entries = []
        last_invalid = []
        last_summary = None
        imported_counts = {}
        line_ips = {}
        cancel_holder = [None]

        def set_progress(done, total):
            if not win.winfo_exists():
                return
            ratio = min(1.0, max(0.0, done / float(total))) if total else 0.0
            if ratio <= 0:
                prog_fill.place_forget()
            else:
                prog_fill.place(x=0, y=0, relwidth=ratio, relheight=1.0)
            summary_label.configure(text="正在扫描… %d / %d" % (done, total), fg=p["accent"])

        def show_lines(lines):
            line_ips.clear()
            result.configure(state="normal")
            result.delete("1.0", "end")
            for idx, item in enumerate(lines, start=1):
                text, tag = item[0], item[1]
                ip_val = item[2] if len(item) > 2 else None
                if ip_val:
                    line_ips[idx] = ip_val
                result.insert("end", text + "\n", tag)
            result.configure(state="disabled")

        def update_filter_styles():
            counts = {
                "all": len(last_entries),
                "risk": sum(1 for e in last_entries if e["level"] == STATUS_RISK),
                "warn_risk": sum(1 for e in last_entries if e["level"] in (STATUS_RISK, STATUS_WARN)),
                "clean": sum(1 for e in last_entries if e["level"] == STATUS_CLEAN),
            }
            labels = {
                "all": "全部 (%d)" % counts["all"],
                "risk": "高风险 (%d)" % counts["risk"],
                "warn_risk": "注意+风险 (%d)" % counts["warn_risk"],
                "clean": "纯净 (%d)" % counts["clean"],
            }
            for mode, btn in filter_buttons.items():
                is_on = mode == active_filter[0]
                btn.configure(
                    text=labels[mode],
                    bg=p["accent"] if is_on else p["card2"],
                    fg=p["accent_fg"] if is_on else p["muted"],
                )

        def render_filtered():
            update_filter_styles()
            visible = filter_scan_entries(last_entries, active_filter[0])
            if not visible and not last_invalid:
                show_lines([("当前筛选条件下无匹配 IP", "muted")])
                return
            lines = [
                ("%-6s %-4s %-5s %-16s %-13s %-22s %s" % (
                    "等级", "风险", "次数", "IP 地址", "位置", "网络 / 组织", "判定摘要"), "head"),
                ("-" * 92, "muted"),
            ]
            level_badge = {
                STATUS_RISK: ("高风险", "risk"),
                STATUS_WARN: ("注意", "warn"),
                STATUS_CLEAN: ("纯净", "clean"),
                "error": ("失败", "err"),
            }
            for item in visible:
                badge, tag = level_badge.get(item["level"], ("未知", "muted"))
                score_s = "%3d" % item["score"] if item["score"] >= 0 else "  -"
                cnt_s = "%4dx" % item["count"]
                place = "/".join(x for x in (item["cc"], item["city"]) if x) or "-"
                org = clip(item["org"] or "-", 20)
                if item["error"]:
                    detail = "ERROR: %s" % item["error"]
                else:
                    detail = item["reasons"][0] if item["reasons"] else item["label"]
                row_text = "%-6s %s  %s %-16s %-13s %-22s %s" % (
                    badge, score_s, cnt_s, item["ip"], clip(place, 12), org, detail
                )
                lines.append((row_text, tag, item["ip"]))
            if active_filter[0] == "all" and last_invalid:
                for bad in last_invalid:
                    lines.append(("%-6s  -     -   %-16s 不是合法 IP" % ("非法", bad), "err"))
            show_lines(lines)

        def set_filter(mode):
            active_filter[0] = mode
            if last_entries or last_invalid:
                render_filtered()
            else:
                update_filter_styles()

        for mode, text in (("all", "全部 (0)"), ("risk", "高风险 (0)"),
                           ("warn_risk", "注意+风险 (0)"), ("clean", "纯净 (0)")):
            b = button(filter_bar, text, lambda m=mode: set_filter(m),
                       bg=p["card2"], fg=p["muted"], font=self.f_tiny, padx=8, pady=2)
            b.pack(side="left", padx=(0, 6))
            filter_buttons[mode] = b
        update_filter_styles()

        def on_double_click(event):
            index = result.index("@%d,%d" % (event.x, event.y))
            line_no = int(index.split(".")[0])
            ip_val = line_ips.get(line_no)
            if ip_val:
                self.query_value(ip_val)
                self.set_status("已在主窗口复核 %s" % ip_val, p["accent"])

        result.bind("<Double-Button-1>", on_double_click)

        def import_log_file():
            path = filedialog.askopenfilename(
                parent=win,
                title="选择日志文件",
                filetypes=[
                    ("日志与文本文件", "*.log *.txt *.csv *.json"),
                    ("所有文件", "*.*"),
                ],
            )
            if not path:
                return
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    raw = fh.read(5 * 1024 * 1024)
            except OSError as exc:
                export_status.configure(text="读取失败：%s" % exc, fg=p["red"])
                return
            extract_mode.set(True)
            ips, counts, skipped = extract_ips_with_counts(raw, exclude_local=skip_local.get())
            if not ips:
                export_status.configure(text="文件中未提取到公网 IP", fg=p["warn_fg"])
                return
            # 若日志很大，直接填入提取后的高优先级 IP 列表（附频次注释便于用户预览），并保留真实日志频次
            preview_ips = ips[:SCAN_LIMIT]
            imported_counts.clear()
            for ip in preview_ips:
                imported_counts[ip] = counts[ip]
            entry.delete("1.0", "end")
            entry.insert("1.0", "\n".join("%s  # %dx" % (ip, counts[ip]) for ip in preview_ips))
            extra = "（共 %d 个唯一 IP，已取最高频前 %d 个）" % (len(ips), SCAN_LIMIT) if len(ips) > SCAN_LIMIT else ""
            skip_note = " · 已忽略 %d 次内网" % skipped if skipped else ""
            summary_label.configure(
                text="已导入文件：提取 %d 个唯一 IP%s%s，点击「开始扫描」" % (len(preview_ips), extra, skip_note),
                fg=p["accent"],
            )
            export_status.configure(text="已载入日志", fg=p["green_fg"])

        button(head, "导入日志文件", import_log_file, bg=p["card2"], fg=p["fg"],
               font=self.f_ui_s, padx=10, pady=2).pack(side="right")

        def current_export_entries():
            visible = filter_scan_entries(last_entries, active_filter[0])
            return [e for e in visible if e["level"] != "error"]

        def do_scan_or_cancel():
            nonlocal last_entries, last_invalid, last_summary
            if cancel_holder[0] is not None:
                cancel_holder[0].set()
                go.configure(text="正在中止…", state="disabled")
                return

            text = entry.get("1.0", "end")
            extracting = extract_mode.get()
            ignore_local = skip_local.get()
            counts = {}
            skipped_local = 0
            if extracting:
                ips, counts, skipped_local = extract_ips_with_counts(text, exclude_local=ignore_local)
                if imported_counts and all(ip in imported_counts and counts.get(ip) == 1 for ip in ips):
                    counts = {ip: imported_counts[ip] for ip in ips}
                    ips = sorted(ips, key=lambda ip: -counts[ip])
                else:
                    imported_counts.clear()
                invalid = []
            else:
                imported_counts.clear()
                ips, invalid = parse_bulk_input(text)
                if ignore_local:
                    before = len(ips)
                    ips = [ip for ip in ips if not is_local_ip(ip)]
                    skipped_local = before - len(ips)
                counts = {ip: 1 for ip in ips}

            last_entries, last_invalid, last_summary = [], invalid, None
            export_status.configure(text="")
            if not ips:
                msg = "未提取到可扫描的公网 IP" if skipped_local else "请先输入或导入包含 IP 的文本"
                show_lines([(msg, "err")] + [("%-16s  不是合法 IP" % bad, "err") for bad in invalid])
                update_filter_styles()
                return
            truncated = 0
            if len(ips) > SCAN_LIMIT:
                truncated = len(ips) - SCAN_LIMIT
                ips = ips[:SCAN_LIMIT]

            key = self.cfg.get("api_key") or None
            cancel_event = threading.Event()
            cancel_holder[0] = cancel_event
            go.configure(text="中止扫描", bg=p["red"], fg="#ffffff")
            set_progress(0, len(ips))
            show_lines([("正在并发扫描 %d 个唯一 IP…" % len(ips), "muted")])

            def on_progress(done_n, total_n):
                if win.winfo_exists():
                    self.root.after(0, lambda d=done_n, t=total_n: set_progress(d, t))

            def done(scan_res, error):
                nonlocal last_entries, last_summary
                cancel_holder[0] = None
                go.configure(state="normal", text="开始扫描", bg=p["accent"], fg=p["accent_fg"])
                prog_fill.place_forget()
                if error is not None:
                    message = str(error) if isinstance(error, ApiError) else "扫描失败：%s" % error
                    show_lines([(message, "err")])
                    summary_label.configure(text=message, fg=p["red"])
                    self.set_status("日志扫描失败", p["red"])
                    return

                last_entries = scan_res["entries"]
                last_summary = scan_res["summary"]
                s = last_summary
                top_cc = " ".join("%s(%d)" % (cc, n) for cc, n in s["top_countries"])
                parts = [
                    "共 %d IP" % s["total"],
                    "高风险 %d" % s["risk"],
                    "注意 %d" % s["warn"],
                    "纯净 %d" % s["clean"],
                ]
                if top_cc:
                    parts.append("Top: " + top_cc)
                if truncated:
                    parts.append("已截断前 %d" % SCAN_LIMIT)
                if scan_res.get("cancelled"):
                    parts.append("已中止")
                summary_color = p["red"] if s["risk"] else (p["warn_fg"] if s["warn"] else p["green_fg"])
                summary_label.configure(text=" · ".join(parts), fg=summary_color)
                active_filter[0] = "all"
                render_filtered()

                # 将前 10 条高风险/有效结果写入历史
                history = self.history
                for item in last_entries[:10]:
                    if item["info"]:
                        place = " / ".join(x for x in (item["cc"], item["city"]) if x) or "?"
                        history = add_history(history, item["ip"], "ip", place)
                if history is not self.history:
                    self._save_history(history)
                self.set_status("日志扫描完成 · %d IP（高风险 %d）" % (s["total"], s["risk"]), summary_color)

            run_background(
                self.root, win,
                lambda: scan_ips_batch(ips, key, counts=counts, progress_cb=on_progress,
                                       cancel_event=cancel_event),
                done,
            )

        def export_csv():
            def status(text, color=None):
                c = color or p["muted"]
                export_status.configure(text=text, fg=c)
                self.set_status(text, c)

            visible = filter_scan_entries(last_entries, active_filter[0])
            if not visible and not last_invalid:
                status("没有可导出的结果", p["red"])
                return
            try:
                path = filedialog.asksaveasfilename(
                    parent=win, title="导出扫描结果 CSV", defaultextension=".csv",
                    initialfile=datetime.now().strftime("pureip-scan-%Y%m%d-%H%M%S.csv"),
                    filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")],
                )
                if not path:
                    status("已取消导出")
                    return
                invalid_to_export = last_invalid if active_filter[0] == "all" else ()
                with open(path, "w", encoding="utf-8-sig", newline="") as output:
                    output.write(scan_rows_to_csv(visible, invalid_to_export))
            except (OSError, tk.TclError):
                status("CSV 导出失败", p["red"])
            else:
                status("CSV 导出成功", p["green_fg"])

        def export_rules(fmt, save_file=False):
            targets = current_export_entries()
            if not targets:
                export_status.configure(text="当前列表无可导出的有效 IP", fg=p["red"])
                return
            content = export_blocklist(targets, fmt)
            if not save_file:
                self._clipboard(content)
                export_status.configure(text="已复制 %d 条 %s 规则" % (len(targets), fmt), fg=p["green_fg"])
                return
            ext_map = {"nginx": ".conf", "iptables": ".sh", "netsh": ".bat", "plain": ".txt"}
            ext = ext_map.get(fmt, ".txt")
            path = filedialog.asksaveasfilename(
                parent=win, title="保存封禁规则", defaultextension=ext,
                initialfile=datetime.now().strftime("pureip-block-%s-%%Y%%m%%d%s" % (fmt, ext)),
                filetypes=[("规则文件", "*" + ext), ("所有文件", "*.*")],
            )
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content + "\n")
            except OSError:
                export_status.configure(text="保存规则失败", fg=p["red"])
            else:
                export_status.configure(text="已保存 %d 条规则" % len(targets), fg=p["green_fg"])

        def open_blocklist_menu(event=None):
            menu = tk.Menu(win, tearoff=0, bg=p["card"], fg=p["fg"],
                           activebackground=p["accent"], activeforeground=p["accent_fg"], bd=0)
            for fmt, label in BLOCKLIST_FORMATS:
                menu.add_command(label="复制 " + label, command=lambda f=fmt: export_rules(f, False))
            menu.add_separator()
            for fmt, label in BLOCKLIST_FORMATS:
                menu.add_command(label="保存 " + label + "…", command=lambda f=fmt: export_rules(f, True))
            bx = block_btn.winfo_rootx()
            by = block_btn.winfo_rooty()
            try:
                menu.tk_popup(bx, by)
            finally:
                menu.grab_release()

        go = button(btnbar, "开始扫描", do_scan_or_cancel, bg=p["accent"], fg=p["accent_fg"],
                    font=self.f_ui_b, padx=14)
        go.pack(side="left")
        button(btnbar, "复制结果", lambda: self._clipboard(result.get("1.0", "end").strip()),
               bg=p["card2"], fg=p["muted"], font=self.f_ui_s).pack(side="left", padx=(8, 0))
        button(btnbar, "导出 CSV", export_csv, bg=p["card2"], fg=p["muted"],
               font=self.f_ui_s).pack(side="left", padx=(8, 0))
        block_btn = button(btnbar, "封禁规则 ▾", open_blocklist_menu, bg=p["card2"], fg=p["fg"],
                           font=self.f_ui_s)
        block_btn.pack(side="left", padx=(8, 0))
        export_status = tk.Label(btnbar, bg=p["bg"], fg=p["muted"], font=self.f_tiny)
        export_status.pack(side="right")

        def on_destroy(event):
            if event.widget is win and cancel_holder[0] is not None:
                cancel_holder[0].set()

        win.bind("<Destroy>", on_destroy, add="+")

    def open_history(self):
        win = self._make_dialog("查询历史", (520, 400), (20, 20))
        if win is None:
            return
        p = self.palette

        tk.Label(win, text="最近查询（点一条重新查询）", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        search = tk.Frame(win, bg=p["bg"])
        search.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(search, text="搜索历史", bg=p["bg"], fg=p["muted"], font=self.f_ui).pack(side="left")
        keyword = tk.StringVar(master=win)
        filter_entry = tk.Entry(search, textvariable=keyword, bg=p["card2"], fg=p["fg"],
                                insertbackground=p["accent"], relief="flat", font=self.f_ui,
                                highlightthickness=1, highlightbackground=p["line"])
        filter_entry.pack(side="left", fill="x", expand=True, padx=(8, 0), ipady=3)

        btnbar = tk.Frame(win, bg=p["bg"])
        btnbar.pack(side="bottom", fill="x", padx=16, pady=12)

        frame = self._dialog_card(win)
        canvas = tk.Canvas(frame, bg=p["card"], highlightthickness=0, width=1, height=1)
        scroll = tk.Scrollbar(frame, command=canvas.yview, bg=p["card2"], troughcolor=p["card"], width=10)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scroll.set)
        inner = tk.Frame(canvas, bg=p["card"])
        canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        def rerender():
            for c in inner.winfo_children():
                c.destroy()
            items = filter_history(self.history, keyword.get())
            canvas.yview_moveto(0)
            if not items:
                message = "（没有匹配的历史）" if self.history else "（暂无历史，查一个 IP 试试）"
                tk.Label(inner, text=message, bg=p["card"], fg=p["dim"],
                         font=self.f_ui, anchor="w").pack(fill="x", padx=12, pady=12)
                return
            for item in items:
                q = item.get("query")
                summary = clip(item.get("summary") or "", 26)
                at = item.get("at") or ""
                rowf = tk.Frame(inner, bg=p["card"])
                rowf.pack(fill="x", padx=8, pady=2)

                def make_cmd(qq):
                    def cmd(e=None):
                        self.collapse(False)
                        self.entry.delete(0, "end")
                        self.entry.insert(0, qq)
                        self.run_query()
                        win.destroy()
                    return cmd

                lbl = tk.Label(rowf, text="%s  ·  %s" % (q, summary), bg=p["card"], fg=p["fg"],
                               font=self.f_ui, anchor="w", cursor="hand2")
                lbl.pack(side="left", fill="x", expand=True)
                lbl.bind("<Button-1>", make_cmd(q))
                tk.Label(rowf, text=at[5:], bg=p["card"], fg=p["dim"], font=self.f_tiny).pack(side="right")

        trace = keyword.trace_add("write", lambda *_: rerender())
        filter_entry.bind("<Destroy>", lambda e: keyword.trace_remove("write", trace))
        rerender()

        def clear():
            if self._save_history([]):
                keyword.set("")
                notice.configure(text="")
            else:
                notice.configure(text="历史保存失败")

        notice = tk.Label(btnbar, bg=p["bg"], fg=p["red"], font=self.f_ui)
        notice.pack(side="left")
        button(btnbar, "清空历史", clear, bg=p["card2"], fg=p["red"], font=self.f_ui).pack(side="right")

    def open_help(self):
        win = self._make_dialog("帮助", (460, 450), (20, 24))
        if win is None:
            return
        p = self.palette

        foot = tk.Frame(win, bg=p["bg"])
        foot.pack(side="bottom", fill="x", padx=16, pady=12)

        def replay_guide():
            win.destroy()
            self.open_guide()

        button(foot, "一步步新手引导", replay_guide, bg=p["card2"], fg=p["accent"],
               font=self.f_ui_b, padx=14).pack(side="left")
        button(foot, "知道了", win.destroy, bg=p["accent"], fg=p["accent_fg"],
               font=self.f_ui_b, padx=20).pack(side="right")

        tk.Label(win, text="PureIP · 使用帮助", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(12, 8))

        frame = self._dialog_card(win)
        text = tk.Text(frame, bg=p["card"], fg=p["fg"], font=self.f_ui_s, relief="flat", bd=0,
                       highlightthickness=0, wrap="char", padx=12, pady=10, width=1, height=1)
        scroll = tk.Scrollbar(frame, command=text.yview, bg=p["card2"], troughcolor=p["card"],
                              width=10)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        text.configure(yscrollcommand=scroll.set)

        help_text = (
            "【出口纯净度与状态图标】\n"
            "· 绿色对勾：出口纯净（无 VPN/代理/Tor/托管/威胁标记）\n"
            "· 黄色感叹号：仅命中机房托管或中继（注意）\n"
            "· 红色感叹号：命中 VPN / 代理 / Tor / 威胁 / 滥用，或检测失败\n"
            "· 点输入框旁「本机」可随时实时检测当前出口；重复查同一 IP/域名 10 分钟内走本地缓存秒出\n"
            "· Windows 托盘同步显示红/黄/绿状态图标，右键可快速检测或复制本机 IP\n\n"
            "【怎么查】\n"
            "· 输入 IP（如 8.8.8.8）→ 地理位置卡片 + 纯净度结论\n"
            "· 输入域名（如 github.com）→ DNS 记录：A/AAAA/MX/NS/TXT 等\n"
            "· 留空直接查询 → 查本机公网 IP\n"
            "· 切回窗口时，空输入框可提示剪贴板中的 IP 或域名，回车直接查询\n"
            "· 结果区右键：复制 IP / 复制位置 / 浏览器打开\n\n"
            "【入站日志风险扫描 / 历史】\n"
            "· 点底部「扫描」：支持导入 .log/.txt/.csv/.json 日志或粘贴文本，自动提取公网 IP 并统计频次（单次最多 100 个）\n"
            "· 免 Key 支持多源风险评分、官方 Tor 库与 100 IP 极速批量扫描。免费 dklyIPdatabase Key 可补充更多威胁与滥用细分标签\n"
            "· 输入完整 HTTP 或 HTTPS 网址可手动检测。Windows 可在托盘或悬浮球右键查看、暂停网页护盾或信任域名\n"
            "· 扫描结果按风险分与出现频次自动排序，支持按高风险/注意/纯净筛选，双击任意 IP 可在主窗深度复核\n"
            "· 支持导出含风险分的 CSV，以及一键生成 Nginx deny / iptables / Windows netsh / 纯 IP 封禁规则\n"
            "· 点底部「历史」：最近 50 条查询，支持按查询内容或摘要实时搜索\n\n"
            "【API Key】\n"
            "· 在「设置」填入 dklyIPdatabase 的免费 key，可先点「测试」确认有效，再保存\n"
            "· 免费注册：ipinfo.dkly.net/dashboard/register.php\n"
            "· Windows 使用 DPAPI 在本机加密保存 key\n\n"
            "【窗口与悬浮球】\n"
            "· 拖标题栏移动；双击标题或点 📌 切换置顶\n"
            "· 点「◐」一键切换 3 套配色（极光暗夜 / 云白极简 / 暮紫微光）\n"
            "· 点「●」、按 Esc 或点击其他软件自动缩成圆形悬浮球；单击球展开，按住球拖动，右键打开菜单\n"
            "· Windows 按 Ctrl+Alt+I 随时唤出窗口；可在「设置」开启开机自启动\n\n"
            "【数据来源】\n"
            "dklyIPdatabase — 免费非商业 IP 地理位置 API\n"
            "ipinfo.dkly.net  ·  PureIP v" + __version__ + "\n"
        )
        text.insert("1.0", help_text)
        text.configure(state="disabled")

    def open_web_guard(self):
        left, top, right, bottom = screen_bounds(self.root)
        size = (min(520, right - left - 16), min(370, bottom - top - 24))
        win = self._make_dialog("网页护盾", size, (18, 20))
        if win is None:
            return
        p = self.palette
        foot = tk.Frame(win, bg=p["bg"])
        foot.pack(side="bottom", fill="x", padx=12, pady=10)
        status = tk.Label(win, bg=p["bg"], fg=p["fg"], font=self.f_ui_b, anchor="w")
        status.pack(fill="x", padx=12, pady=(12, 2))
        tk.Label(win, text="最近检测只在本次运行中保留域名。手动检测可在主窗口输入完整网址。",
                 bg=p["bg"], fg=p["muted"], justify="left", anchor="w", wraplength=size[0] - 26,
                 font=self.f_ui_s).pack(fill="x", padx=12, pady=(0, 5))
        area = tk.Frame(win, bg=p["card"])
        area.pack(fill="both", expand=True, padx=12, pady=4)
        scrollbar = tk.Scrollbar(area, orient="vertical")
        scrollbar.pack(side="right", fill="y")
        rows = tk.Listbox(area, bg=p["card"], fg=p["fg"], selectbackground=p["accent"],
                          selectforeground=p["accent_fg"], relief="flat", font=self.f_ui_s,
                          yscrollcommand=scrollbar.set, exportselection=False)
        rows.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=rows.yview)
        recent = []

        def refresh():
            enabled = web_guard_enabled(self.cfg)
            state = ("已开启" if self._web_monitor.active else "暂不可用") if enabled else "已暂停"
            status.configure(text="网页护盾 · " + (state if BROWSER_SUPPORTED else "当前平台仅支持手动检测"))
            toggle.configure(text="暂停" if enabled else "开启")
            recent[:] = list(self._web_recent)
            rows.delete(0, "end")
            for idx, row in enumerate(recent):
                stamp = datetime.fromtimestamp(row["time"]).strftime("%H:%M:%S")
                rows.insert("end", "%s  %s  %d/100  %s" % (stamp, row["label"], row["score"], row["host"]))
                rows.itemconfigure(idx, fg={"risk": p["red"], "warn": p["warn_fg"]}.get(row["level"], p["fg"]))
            names = sorted(whitelist_domains(self.cfg.get("web_guard_whitelist", ())))
            count.configure(text="白名单 %d 个域名" % len(names))

        def change():
            self.toggle_web_guard()
            refresh()

        def trust():
            picked = rows.curselection()
            if picked and self.trust_web_guard_host(recent[picked[0]]["host"]):
                refresh()

        toggle = button(foot, "暂停", change, bg=p["card2"], fg=p["fg"], font=self.f_ui_s)
        toggle.pack(side="left")
        if not BROWSER_SUPPORTED:
            toggle.configure(state="disabled")
        button(foot, "刷新", refresh, bg=p["card2"], fg=p["fg"], font=self.f_ui_s).pack(side="left", padx=4)
        button(foot, "信任选中域名", trust, bg=p["accent"], fg=p["accent_fg"],
               font=self.f_ui_s).pack(side="right")
        count = tk.Label(foot, bg=p["bg"], fg=p["muted"], font=self.f_tiny)
        count.pack(side="left")
        refresh()

    def open_update_dialog(self, initial_info=None):
        """检查更新、下载校验并交接 Windows 绿色版的原地替换。"""
        left, top, right, bottom = screen_bounds(self.root)
        size = (min(520, right - left - 16), min(420, bottom - top - 24))
        win = self._make_dialog("检查更新", size, (24, 24))
        if win is None:
            return
        p = self.palette

        foot = tk.Frame(win, bg=p["bg"])
        foot.pack(side="bottom", fill="x", padx=16, pady=(8, 14))
        check_row = tk.Frame(foot, bg=p["bg"])
        check_row.pack(fill="x")
        download_row = tk.Frame(foot, bg=p["bg"])
        download_row.pack(fill="x", pady=(6, 0))

        head = tk.Frame(win, bg=p["bg"])
        head.pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(head, text="PureIP · 版本更新", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(side="left")
        ver_badge = tk.Label(head, text="当前 v%s" % __version__, bg=p["card2"], fg=p["muted"],
                             font=self.f_tiny, padx=8, pady=2)
        ver_badge.pack(side="right")

        summary_lbl = tk.Label(win, text="正在连接 GitHub Releases 检查更新…",
                               bg=p["bg"], fg=p["muted"], font=self.f_ui_b, anchor="w")
        summary_lbl.pack(fill="x", padx=16, pady=(2, 6))

        prog_bg = tk.Frame(win, bg=p["card2"], height=4)
        prog_bg.pack(fill="x", padx=16, pady=(0, 6))
        prog_bg.pack_propagate(False)
        prog_fill = tk.Frame(prog_bg, bg=p["accent"], height=4)

        card = self._dialog_card(win)
        notes = tk.Text(card, bg=p["card"], fg=p["fg"], font=self.f_ui_s, relief="flat", bd=0,
                        highlightthickness=0, wrap="char", padx=12, pady=10, width=1, height=1)
        scroll = tk.Scrollbar(card, command=notes.yview, bg=p["card2"], troughcolor=p["card"], width=10)
        scroll.pack(side="right", fill="y")
        notes.pack(side="left", fill="both", expand=True)
        notes.configure(yscrollcommand=scroll.set, state="disabled")

        executable = running_executable()
        state = {"info": initial_info, "download": None, "checking": False, "stop_check_poll": None}
        stage_lock = threading.Lock()

        def set_notes(text):
            notes.configure(state="normal")
            notes.delete("1.0", "end")
            notes.insert("1.0", text)
            notes.configure(state="disabled")

        def render_info(info):
            state["info"] = info
            self._latest_update = info if info["has_update"] else None
            self._show_update_badge(self._latest_update)
            if info["has_update"]:
                ver_badge.configure(text="v%s → v%s" % (info["current"], info["latest"]),
                                    fg=p["green_fg"])
                summary_lbl.configure(text="发现新版本 PureIP v%s" % info["latest"], fg=p["green_fg"])
                body = info["notes"] or "该版本未填写发布说明，可点击下方按钮下载或打开发布页查看。"
                set_notes(body)
            else:
                ver_badge.configure(text="当前 v%s" % info["current"], fg=p["muted"])
                summary_lbl.configure(text="当前已是最新版本（v%s）" % info["current"], fg=p["accent"])
                set_notes("最新正式版：v%s\n\n%s" % (
                    info["latest"], info["notes"] or "暂无更多更新说明。"))
            refresh_buttons()

        def refresh_buttons():
            active = state["download"]
            checking = state["checking"]
            info = state["info"] or {}
            available = not (active or checking) and info.get("has_update") and info.get("download_url")
            dl_btn.configure(state="normal" if available else "disabled")
            if install_btn is not None:
                install_btn.configure(state="normal" if available else "disabled")
            ignore_btn.configure(state="normal" if available else "disabled")
            recheck_btn.configure(state="disabled" if active or checking else "normal")
            cancel_btn.configure(state="normal" if active and not active["cancel"].is_set() else "disabled")

        def run_check():
            state["checking"] = True
            refresh_buttons()
            summary_lbl.configure(text="正在检查最新版本…", fg=p["accent"])

            def done(info, error):
                state["checking"] = False
                if error is not None:
                    msg = str(error) if isinstance(error, UpdateError) else "检查更新失败：%s" % error
                    summary_lbl.configure(text=msg, fg=p["red"])
                    set_notes("请确认网络连接正常，或点击「打开发布页」在浏览器查看最新版本。")
                    refresh_buttons()
                    return
                render_info(info)

            state["stop_check_poll"] = run_background(self.root, win, check_for_update, done)

        def download_update(*, install=False, choose_other=False):
            info = state.get("info")
            if not info or not info.get("download_url") or state["download"]:
                return
            path = None
            if not install:
                default_dir = os.path.dirname(executable) if executable and not choose_other else None
                path = filedialog.asksaveasfilename(
                    parent=win, title="另存新版 PureIP" if choose_other else "保存新版 PureIP",
                    initialdir=default_dir, initialfile="PureIP-v%s.exe" % info["latest"],
                    defaultextension=".exe", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
                )
                if not path:
                    return
                if executable and os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(executable)):
                    summary_lbl.configure(text="请另存为其他文件，原地更新请用「一键更新并重启」", fg=p["warn_fg"])
                    return
            transfer = {"cancel": threading.Event(), "progress": None, "stage": None, "timer": None}
            state["download"] = transfer
            refresh_buttons()
            summary_lbl.configure(text="正在下载 v%s…" % info["latest"], fg=p["accent"])

            def show_progress():
                if transfer["cancel"].is_set():
                    return
                if transfer["progress"] is not None:
                    downloaded, total = transfer["progress"]
                    if total > 0:
                        ratio = min(1.0, downloaded / float(total))
                        prog_fill.place(x=0, y=0, relwidth=ratio, relheight=1.0)
                        summary_lbl.configure(
                            text="正在下载 v%s… %.1f / %.1f MB" % (
                                info["latest"], downloaded / 1048576.0, total / 1048576.0),
                            fg=p["accent"],
                        )
                    else:
                        summary_lbl.configure(
                            text="正在下载 v%s… %.1f MB" % (info["latest"], downloaded / 1048576.0),
                            fg=p["accent"],
                        )
                transfer["timer"] = win.after(100, show_progress)

            def on_prog(downloaded, total):
                transfer["progress"] = (downloaded, total)

            def work():
                options = {"progress_cb": on_prog, "cancel_event": transfer["cancel"],
                           "checksum_required": bool(info.get("checksum_required"))}
                if not install:
                    return download_release_asset(info["download_url"], path, **options)
                staged = stage_release_asset(info["download_url"], executable, **options)
                with stage_lock:
                    if not transfer["cancel"].is_set():
                        transfer["stage"] = staged
                        return staged
                discard_update_file(staged)
                raise UpdateCancelled("已取消下载")

            def done(saved_path, error):
                if transfer["timer"] is not None:
                    win.after_cancel(transfer["timer"])
                prog_fill.place_forget()
                state["download"] = None
                refresh_buttons()
                if isinstance(error, UpdateCancelled) or (transfer["cancel"].is_set() and (error or install)):
                    summary_lbl.configure(text="已取消下载", fg=p["muted"])
                elif install and isinstance(error, UpdateDestinationError):
                    summary_lbl.configure(text="当前程序目录不可写，请另存新版 EXE", fg=p["warn_fg"])
                    download_update(choose_other=True)
                elif error is not None:
                    summary_lbl.configure(text=str(error), fg=p["red"])
                elif install:
                    try:
                        launch_windows_update(executable, saved_path)
                    except UpdateError as exc:
                        discard_update_file(saved_path)
                        summary_lbl.configure(text=str(exc), fg=p["red"])
                    else:
                        transfer["stage"] = None
                        self.quit()
                else:
                    summary_lbl.configure(text="已下载至：%s" % clip(saved_path, 48), fg=p["green_fg"])
                    self.set_status("新版 PureIP 已下载完成", p["green_fg"])
                    if sys.platform == "win32":
                        try:
                            os.startfile(os.path.dirname(os.path.abspath(saved_path)))
                        except OSError:
                            pass

            show_progress()
            # 主窗口退出时也让下载线程运行清理逻辑。
            transfer["stop_poll"] = run_background(self.root, win, work, done, daemon=False)

        def cancel_download():
            transfer = state["download"]
            if transfer is None:
                return
            with stage_lock:
                transfer["cancel"].set()
                staged, transfer["stage"] = transfer["stage"], None
            discard_update_file(staged)
            if transfer["timer"] is not None:
                win.after_cancel(transfer["timer"])
                transfer["timer"] = None

        def cancel_from_button():
            cancel_download()
            refresh_buttons()
            summary_lbl.configure(text="正在取消下载并清理临时文件…", fg=p["muted"])

        def on_destroy(event):
            if event.widget is win:
                cancel_download()
                transfer = state["download"]
                if transfer and transfer.get("stop_poll"):
                    transfer["stop_poll"]()
                if state["stop_check_poll"]:
                    state["stop_check_poll"]()

        def open_release_page():
            info = state.get("info") or {}
            webbrowser.open(info.get("html_url") or RELEASES_PAGE)

        def ignore_this_version():
            info = state.get("info")
            if info and info.get("latest"):
                if not self._save_config(dict(self.cfg, ignored_update_version=info["latest"])):
                    summary_lbl.configure(text="无法保存忽略设置，请重试", fg=p["red"])
                    return
                self._latest_update = None
                self._show_update_badge(None)
                self.set_status("已忽略 v%s 更新提示" % info["latest"], p["muted"])
            win.destroy()

        win.bind("<Destroy>", on_destroy, add="+")
        recheck_btn = button(check_row, "重新检查", run_check, bg=p["card2"], fg=p["fg"],
                             font=self.f_ui_s, padx=10, pady=4)
        recheck_btn.pack(side="left")
        button(check_row, "打开发布页", open_release_page, bg=p["card2"], fg=p["muted"],
               font=self.f_ui_s, padx=10, pady=4).pack(side="left", padx=(6, 0))
        ignore_btn = button(check_row, "忽略此版", ignore_this_version, bg=p["card2"], fg=p["muted"],
                            font=self.f_ui_s, padx=8, pady=4)
        ignore_btn.pack(side="left", padx=(6, 0))
        cancel_btn = button(download_row, "取消下载", cancel_from_button, bg=p["card2"], fg=p["muted"],
                            font=self.f_ui_s, padx=8, pady=4)
        cancel_btn.pack(side="left")
        install_btn = None
        if executable:
            install_btn = button(download_row, "一键更新并重启", lambda: download_update(install=True),
                                 bg=p["accent"], fg=p["accent_fg"], font=self.f_ui_b, padx=8, pady=4)
            install_btn.pack(side="right")
        dl_btn = button(download_row, "仅下载安装包" if executable else "下载新版 EXE", download_update,
                        bg=p["card2"] if executable else p["accent"], fg=p["fg"] if executable else p["accent_fg"],
                        font=self.f_ui_s, padx=8, pady=4)
        dl_btn.pack(side="right")

        if initial_info is not None:
            render_info(initial_info)
        else:
            run_check()

    def open_settings(self):
        left, top, right, bottom = screen_bounds(self.root)
        size = (min(540, right - left - 16), min(560, bottom - top - 24))
        win = self._make_dialog("设置", size, (36, 20))
        if win is None:
            return
        p = self.palette

        # 底部按钮栏先用 side="bottom" 固定占位，高分屏绝不截断
        buttons = tk.Frame(win, bg=p["bg"])
        buttons.pack(side="bottom", fill="x", padx=16, pady=(6, 14))

        notice = tk.Label(win, bg=p["bg"], fg=p["muted"], font=self.f_ui_s, anchor="w")
        notice.pack(side="bottom", fill="x", padx=16, pady=(2, 0))

        # 顶部实时状态总览：让用户一眼确认各功能当前是否真正生效
        status_card = tk.Frame(win, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        status_card.pack(fill="x", padx=16, pady=(12, 8))
        status_inner = tk.Frame(status_card, bg=p["card"])
        status_inner.pack(fill="x", padx=12, pady=8)
        tk.Label(status_inner, text="PureIP 设置 · 当前生效状态", bg=p["card"], fg=p["accent"],
                 font=self.f_ui_b, anchor="w").pack(fill="x")
        live_summary = tk.Label(status_inner, text="", bg=p["card"], fg=p["muted"],
                                font=self.f_tiny, anchor="w", justify="left", wraplength=size[0] - 60)
        live_summary.pack(fill="x", pady=(3, 0))

        def refresh_live_summary():
            mode_txt = "带 Key 模式" if (self.cfg.get("api_key") or "").strip() else "免 Key 极速模式"
            hk_txt = "快捷键已启用" if self._hotkey_poll is not None else (
                "快捷键未注册" if HOTKEY_SUPPORTED and global_hotkey_enabled(self.cfg) else "快捷键已关闭")
            guard_txt = ("护盾运行中" if self._web_monitor.active else "护盾已开启，等待启动") if (
                BROWSER_SUPPORTED and web_guard_enabled(self.cfg)) else ("护盾已暂停" if BROWSER_SUPPORTED else "护盾手动检测")
            if AUTOSTART_SUPPORTED and is_autostart_enabled():
                auto_txt = "开机自启：静默托盘" if is_autostart_minimized() else "开机自启：开"
            else:
                auto_txt = "开机自启：关"
            wl_cnt = len(whitelist_domains(self.cfg.get("web_guard_whitelist", ())))
            live_summary.configure(
                text="%s  ·  %s  ·  %s（白名单 %d） ·  %s  ·  v%s" % (
                    mode_txt, hk_txt, guard_txt, wl_cnt, auto_txt, __version__
                )
            )

        refresh_live_summary()

        # 可滚动主体区域，确保任何高分屏缩放都不会挤爆窗口
        scroll_area = tk.Frame(win, bg=p["bg"])
        scroll_area.pack(fill="both", expand=True, padx=16)
        canvas = tk.Canvas(scroll_area, bg=p["bg"], highlightthickness=0)
        scrollbar = tk.Scrollbar(scroll_area, orient="vertical", command=canvas.yview, width=10)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        body = tk.Frame(canvas, bg=p["bg"])
        body_win = canvas.create_window(0, 0, window=body, anchor="nw")
        body.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(body_win, width=e.width))
        win.bind("<MouseWheel>", lambda e: canvas.yview_scroll(-e.delta // 120, "units"))
        win.bind("<Button-4>", lambda _: canvas.yview_scroll(-1, "units"))
        win.bind("<Button-5>", lambda _: canvas.yview_scroll(1, "units"))

        def make_section(title):
            box = tk.Frame(body, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
            box.pack(fill="x", pady=(0, 8))
            inner = tk.Frame(box, bg=p["card"])
            inner.pack(fill="x", padx=12, pady=8)
            tk.Label(inner, text=title, bg=p["card"], fg=p["fg"],
                     font=self.f_ui_b, anchor="w").pack(fill="x", pady=(0, 4))
            return inner

        # --- 分组 1：数据源（可选 API Key）与缓存 ---
        sec_api = make_section("数据源（免 Key 即可用）与本地缓存")
        tk.Label(
            sec_api,
            text="免 Key 已支持多源评分、官方 Tor 库和 100 IP 极速扫描；填入免费 dklyIPdatabase Key 可补充威胁/滥用细分标签。",
            bg=p["card"], fg=p["dim"], font=self.f_tiny, justify="left",
            wraplength=size[0] - 68, anchor="w",
        ).pack(fill="x")

        key_row = tk.Frame(sec_api, bg=p["card"])
        key_row.pack(fill="x", pady=(6, 2))
        entry = tk.Entry(key_row, bg=p["card2"], fg=p["fg"], insertbackground=p["accent"], relief="flat",
                         font=self.f_mono, width=1, highlightthickness=1,
                         highlightbackground=p["line"])
        entry.pack(side="left", fill="x", expand=True, ipady=4)
        entry.insert(0, self.cfg.get("api_key") or "")
        entry.focus_set()

        def test_key():
            key = entry.get().strip()
            if not key:
                notice.configure(text="请先输入 API key（不填也可直接使用免 Key 模式）", fg=p["warn_fg"])
                return
            test.configure(state="disabled")
            notice.configure(text="正在测试 API Key…", fg=p["accent"])

            def done(_result, error):
                test.configure(state="normal")
                if entry.get().strip() != key:
                    notice.configure(text="API key 已更改，请重新测试", fg=p["muted"])
                elif error is None:
                    notice.configure(text="API Key 有效，点击「保存」即可启用", fg=p["green_fg"])
                else:
                    code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                    notice.configure(text="测试失败 · %s" % code, fg=p["red"])

            run_background(self.root, win, lambda: lookup_ip("8.8.8.8", key), done)

        def do_clear_cache():
            if messagebox.askyesno("清缓存", "确定清空本次运行的 IP 和 DNS 查询缓存吗？", parent=win):
                clear_cache()
                notice.configure(text="已清空 10 分钟查询缓存，下次查询将实时拉取最新数据", fg=p["green_fg"])

        test = button(key_row, "测试", test_key, bg=p["card2"], fg=p["fg"],
                      font=self.f_ui_s, padx=10, pady=3)
        test.pack(side="left", padx=(6, 0))
        button(key_row, "清缓存", do_clear_cache, bg=p["card2"], fg=p["muted"],
               font=self.f_ui_s, padx=8, pady=3).pack(side="left", padx=(6, 0))

        # --- 分组 2：外观与常规 ---
        sec_ui = make_section("外观与常规交互")
        theme_row = tk.Frame(sec_ui, bg=p["card"])
        theme_row.pack(fill="x", pady=(0, 4))
        tk.Label(theme_row, text="界面配色：", bg=p["card"], fg=p["muted"], font=self.f_ui_s).pack(side="left")
        selected_theme = tk.StringVar(master=win, value=theme_name(self.cfg))
        for tid in ("midnight", "snow", "violet"):
            tk.Radiobutton(
                theme_row, text=THEMES[tid]["name"], variable=selected_theme, value=tid,
                bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
                selectcolor=p["card2"], font=self.f_ui_s, highlightthickness=0,
            ).pack(side="left", padx=(4, 4))

        clipboard_hint = tk.BooleanVar(master=win, value=self.cfg.get("clipboard_hint", True))
        global_hotkey = tk.BooleanVar(master=win, value=global_hotkey_enabled(self.cfg))
        auto_shrink_orb = tk.BooleanVar(master=win, value=auto_shrink_orb_enabled(self.cfg))
        close_to_tray = tk.BooleanVar(master=win, value=close_to_tray_enabled(self.cfg))
        autostart_initial = is_autostart_enabled()
        autostart_min_initial = is_autostart_minimized() if autostart_initial else autostart_minimized_enabled(self.cfg)
        autostart_var = tk.BooleanVar(master=win, value=autostart_initial)
        autostart_min_var = tk.BooleanVar(master=win, value=autostart_min_initial)

        grid_ui = tk.Frame(sec_ui, bg=p["card"])
        grid_ui.pack(fill="x")
        grid_ui.columnconfigure(0, weight=1)
        grid_ui.columnconfigure(1, weight=1)
        autostart_min_chk = None
        for idx, (text, var, enabled) in enumerate((
            ("读取剪贴板提示", clipboard_hint, True),
            ("全局快捷键 (Ctrl+Alt+I)", global_hotkey, HOTKEY_SUPPORTED),
            ("失焦自动缩成悬浮球", auto_shrink_orb, True),
            ("关闭按钮(✕)藏到托盘", close_to_tray, TRAY_SUPPORTED),
            ("开机自动启动 PureIP", autostart_var, AUTOSTART_SUPPORTED),
            ("开机时静默隐藏到托盘", autostart_min_var, AUTOSTART_SUPPORTED and TRAY_SUPPORTED),
        )):
            chk = tk.Checkbutton(
                grid_ui, text=text, variable=var, bg=p["card"], fg=p["fg"],
                activebackground=p["card"], activeforeground=p["fg"], selectcolor=p["card2"],
                state="normal" if enabled else "disabled",
                font=self.f_ui_s, highlightthickness=0, anchor="w",
            )
            chk.grid(row=idx // 2, column=idx % 2, sticky="w", padx=(0, 8), pady=1)
            if text == "开机时静默隐藏到托盘":
                autostart_min_chk = chk

        def sync_autostart_min_state(*_):
            if autostart_min_chk is not None and AUTOSTART_SUPPORTED and TRAY_SUPPORTED:
                autostart_min_chk.configure(state="normal" if autostart_var.get() else "disabled")

        autostart_var.trace_add("write", sync_autostart_min_state)
        sync_autostart_min_state()

        # --- 分组 3：出口监控与网页安全护盾 ---
        sec_guard = make_section("出口监控与全浏览器网页护盾")
        auto_check_self = tk.BooleanVar(master=win, value=auto_check_self_enabled(self.cfg))
        alert_on_risk = tk.BooleanVar(master=win, value=alert_on_risk_enabled(self.cfg))
        web_guard = tk.BooleanVar(master=win, value=web_guard_enabled(self.cfg))

        grid_guard = tk.Frame(sec_guard, bg=p["card"])
        grid_guard.pack(fill="x")
        grid_guard.columnconfigure(0, weight=1)
        grid_guard.columnconfigure(1, weight=1)
        for idx, (text, var, enabled) in enumerate((
            ("启动自动检测本机 IP", auto_check_self, True),
            ("出口变红时发送提醒", alert_on_risk, True),
            ("全浏览器网页安全护盾", web_guard, BROWSER_SUPPORTED),
        )):
            tk.Checkbutton(
                grid_guard, text=text, variable=var, bg=p["card"], fg=p["fg"],
                activebackground=p["card"], activeforeground=p["fg"], selectcolor=p["card2"],
                state="normal" if enabled else "disabled",
                font=self.f_ui_s, highlightthickness=0, anchor="w",
            ).grid(row=idx // 2, column=idx % 2, sticky="w", padx=(0, 8), pady=1)

        interval_row = tk.Frame(sec_guard, bg=p["card"])
        interval_row.pack(fill="x", pady=(6, 0))
        tk.Label(interval_row, text="定时巡检：", bg=p["card"], fg=p["muted"], font=self.f_ui_s).pack(side="left")
        monitor_interval = tk.IntVar(master=win, value=monitor_interval_seconds(self.cfg))
        for label, secs in (("关闭", 0), ("1 分钟", 60), ("5 分钟", 300), ("15 分钟", 900)):
            tk.Radiobutton(
                interval_row, text=label, variable=monitor_interval, value=secs,
                bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
                selectcolor=p["card2"], font=self.f_ui_s, highlightthickness=0,
            ).pack(side="left", padx=(3, 1))
        button(interval_row, "护盾白名单", self.open_web_guard, bg=p["card2"], fg=p["accent"],
               font=self.f_tiny, padx=8, pady=2).pack(side="right")

        # --- 分组 4：版本与自动更新 ---
        sec_upd = make_section("版本与自动更新")
        auto_update = tk.BooleanVar(master=win, value=auto_check_update_enabled(self.cfg))
        upd_row = tk.Frame(sec_upd, bg=p["card"])
        upd_row.pack(fill="x")
        tk.Checkbutton(
            upd_row, text="启动时自动检查新版本（发现新版时提醒）", variable=auto_update,
            bg=p["card"], fg=p["fg"], activebackground=p["card"], activeforeground=p["fg"],
            selectcolor=p["card2"], font=self.f_ui_s, highlightthickness=0, anchor="w",
        ).pack(side="left")
        button(upd_row, "立即检查更新", lambda: self.open_update_dialog(self._latest_update),
               bg=p["card2"], fg=p["accent"], font=self.f_ui_s, padx=10, pady=2).pack(side="right")

        def reset_defaults():
            selected_theme.set("midnight")
            clipboard_hint.set(True)
            global_hotkey.set(True)
            auto_shrink_orb.set(True)
            close_to_tray.set(False)
            autostart_var.set(False)
            auto_check_self.set(True)
            alert_on_risk.set(True)
            web_guard.set(True)
            monitor_interval.set(0)
            auto_update.set(True)
            autostart_min_var.set(True)
            notice.configure(text="已恢复推荐默认选项（保留 API Key），点击「保存」生效", fg=p["accent"])

        def save():
            new_key = entry.get().strip()
            old_key = self.cfg.get("api_key") or ""
            new_theme = selected_theme.get()
            cfg = dict(
                self.cfg,
                api_key=new_key,
                theme=new_theme,
                clipboard_hint=clipboard_hint.get(),
                global_hotkey=global_hotkey.get(),
                auto_check_self=auto_check_self.get(),
                auto_shrink_orb=auto_shrink_orb.get(),
                alert_on_risk=alert_on_risk.get(),
                close_to_tray=close_to_tray.get(),
                monitor_interval=monitor_interval.get(),
                web_guard_enabled=web_guard.get(),
                auto_check_update=auto_update.get(),
                autostart_minimized=autostart_min_var.get(),
            )
            cfg.pop(KEY_DECRYPT_FAILED, None)
            autostart_note = ""
            if AUTOSTART_SUPPORTED and (
                autostart_var.get() != autostart_initial
                or (autostart_var.get() and autostart_min_var.get() != autostart_min_initial)
            ):
                ok = set_autostart(autostart_var.get(), minimized=autostart_min_var.get())
                if ok:
                    if not autostart_var.get():
                        autostart_note = " · 自启已关"
                    elif autostart_min_var.get():
                        autostart_note = " · 自启已开(静默托盘)"
                    else:
                        autostart_note = " · 自启已开"
                else:
                    autostart_note = " · 自启设置失败"
            if self._save_config(cfg):
                if new_key != old_key:
                    clear_cache()
                if not cfg["clipboard_hint"]:
                    self._clear_clipboard_hint()
                self.set_theme(new_theme)
                self._update_mode_hint()
                win.destroy()
                self._update_global_hotkey()
                self._update_web_guard()
                self._schedule_monitor()
                # 给出明确的设置生效确认，不覆盖快捷键冲突提示
                if "已被占用" not in self.status.cget("text"):
                    confirm = ["设置已保存"]
                    if cfg["monitor_interval"]:
                        confirm.append("巡检 %d 分钟" % (cfg["monitor_interval"] // 60))
                    if BROWSER_SUPPORTED:
                        confirm.append("护盾开" if cfg["web_guard_enabled"] else "护盾关")
                    self.set_status(" · ".join(confirm) + autostart_note, self.palette["green_fg"])
            else:
                notice.configure(text="配置保存失败", fg=p["red"])

        button(buttons, "恢复默认", reset_defaults, bg=p["card2"], fg=p["muted"],
               font=self.f_ui_s, padx=10).pack(side="left")
        button(buttons, "保存", save, bg=p["accent"], fg=p["accent_fg"], font=self.f_ui_b,
               padx=16).pack(side="right")
        button(buttons, "取消", win.destroy, bg=p["card2"], fg=p["muted"],
               font=self.f_ui).pack(side="right", padx=(0, 8))
        entry.bind("<Return>", lambda e: save())
