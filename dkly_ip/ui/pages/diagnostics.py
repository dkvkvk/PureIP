"""Embedded diagnostics page."""

import tkinter as tk

from ...env_check import PROBE_SERVICES, check_environment, compute_risk_score, run_full_diagnostics
from ...reputation import SIGNALS, build_reputation
from ...status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..widgets import OrbitGauge, button, make_scrollable, run_background
from .base import Page, adaptive_wrap, section_card


class DiagnosticsTab(Page):
    """内嵌环境体检视图。"""

    def __init__(self, app, parent):
        super().__init__(app, parent)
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
        adaptive_wrap(self.score_label).pack(fill="x")
        self.source_label = tk.Label(score_col, text="", bg=p["bg"], fg=p["muted"],
                                     font=app.f_tiny, anchor="w", justify="left")
        adaptive_wrap(self.source_label)
        self.source_label.pack(fill="x", pady=(2, 0))

        bar_bg = tk.Frame(self.frame, bg=p["card2"], height=3)
        bar_bg.pack(fill="x", pady=(0, 8))
        bar_bg.pack_propagate(False)
        self.bar_fill = tk.Frame(bar_bg, height=3)

        outer, self.canvas, content = make_scrollable(self.frame, p["bg"])
        outer.pack(fill="both", expand=True)

        # 卡片 1：出口与信誉
        env_card = section_card(content, p, "出口画像、多源信号与泄漏检测")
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
                           anchor="w", justify="left")
            adaptive_wrap(val)
            val.pack(side="left", fill="x", expand=True)
            self.rows[key] = val

        # 卡片 2：五维扣分
        dim_card = section_card(content, p, "五维扣分明细")
        self.dim_label = tk.Label(dim_card, text="—", bg=p["card"], fg=p["muted"],
                                  font=app.f_ui_s, anchor="w", justify="left")
        adaptive_wrap(self.dim_label)
        self.dim_label.pack(fill="x")

        # 卡片 3：AI 与常用服务
        self.probe_status = None

        def _probe_right(h):
            self.probe_status = tk.Label(h, text="等待测速…", bg=p["card"], fg=p["dim"], font=app.f_tiny)
            self.probe_status.pack(side="right")

        probe_card = section_card(content, p, "AI 与常用服务实测", _probe_right)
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
        if self._running:
            return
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
        self.diag_gauge.set_state(None, STATUS_BUSY)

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
                self._refresh_view()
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
