"""Home search and rendering for IP, DNS and web results."""

import time
import tkinter as tk
import urllib.parse

from ..api import ApiError, HOST, lookup_dns
from ..config import KEY_DECRYPT_FAILED, add_history
from ..env_check import check_environment
from ..formatting import clip, copy_text, dns_lines, format_tz_offset, summarize, web_guard_lines
from ..reputation import build_reputation, lookup_assessment_ip, lookup_reputation
from ..status import STATUS_BUSY, STATUS_IDLE, STATUS_RISK, STATUS_WARN, assess_ip
from ..validate import clipboard_candidate, is_ip, looks_like_host
from ..web_guard import analyze_url
from .pages.base import adaptive_wrap
from .widgets import CircleIcon, OrbitGauge, context_menu, run_background


class HomeView:
    def _build_home(self):
        p = self.palette
        # Keep enough height for the entry's font and its vertical padding.
        row = tk.Frame(self.home_page, bg=p["bg"], height=max(34, self.f_mono.metrics("linespace") + 14))
        row.pack(fill="x")
        row.pack_propagate(False)
        self.search_row = row

        holder = tk.Frame(row, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        holder.pack(side="left", fill="both", expand=True)
        self.entry_holder = holder
        self._query_text = tk.StringVar(master=self.root)
        self.entry = tk.Entry(holder, bg=p["card"], fg=p["fg"], insertbackground=p["accent"],
                              relief="flat", font=self.f_mono, bd=0, highlightthickness=0,
                              width=1, textvariable=self._query_text)
        self.entry.pack(fill="both", expand=True, padx=10, pady=6)
        self.entry.bind("<Return>", lambda e: self.run_query(use_clipboard_hint=True))
        self.entry.bind("<Button-1>", lambda e: self.entry.focus_force())
        self.entry.bind("<FocusIn>",
                        lambda e: holder.configure(highlightbackground=self.palette["accent"]))
        self.entry.bind("<FocusOut>",
                        lambda e: holder.configure(highlightbackground=self.palette["line"]))
        self.entry.bind("<BackSpace>", lambda e: self._clear_clipboard_hint())
        self.entry.bind("<Delete>", lambda e: self._clear_clipboard_hint())
        self._clipboard_prompt = tk.Label(holder, bg=p["card"], fg=p["dim"], font=self.f_mono,
                                          bd=0, padx=0, pady=0, anchor="w", cursor="xterm")
        self._clipboard_prompt.bind("<Button-1>", lambda e: self.entry.focus_force())
        self._query_text.trace_add("write", lambda *_: self._clear_clipboard_hint())

        self.go = tk.Label(row, text="查询", bg=p["accent"], fg=p["accent_fg"],
                           font=self.f_ui_b, padx=14, cursor="hand2")
        self.go.pack(side="left", fill="y", padx=(7, 0))
        self.go.bind("<Button-1>", lambda e: self.run_query())

        self.btn_self = tk.Label(row, text="本机", bg=p["card"], fg=p["muted"], font=self.f_ui,
                                 padx=10, cursor="hand2",
                                 highlightthickness=1, highlightbackground=p["line"])
        self.btn_self.pack(side="left", fill="y", padx=(6, 0))
        self.btn_self.bind("<Button-1>", lambda e: self.check_self_ip())
        self.btn_self.bind(
            "<Enter>",
            lambda e: self.btn_self.configure(fg=self.palette["fg"],
                                              highlightbackground=self.palette["accent"]),
        )
        self.btn_self.bind(
            "<Leave>",
            lambda e: self.btn_self.configure(fg=self.palette["muted"],
                                              highlightbackground=self.palette["line"]),
        )

        # 主卡片
        self.card = tk.Frame(self.home_page, bg=p["card"], highlightthickness=1, highlightbackground=p["line"])
        self.card.pack(fill="both", expand=True, pady=(10, 0))

        # 卡片头部：左 36px 抗锯齿渐变圆标，右 IP + 一句话结论 + 元信息
        header = tk.Frame(self.card, bg=p["card"])
        header.pack(fill="x", padx=14, pady=(12, 10))
        self.card_header = header

        self.card_badge = CircleIcon(header, prefix="badge", bg=p["card"], level=STATUS_IDLE)
        self.card_badge.pack(side="left", padx=(0, 12), pady=2)

        self.orbit_gauge = OrbitGauge(header, size=62, bg=p["card"], palette=p)
        self.orbit_gauge.pack(side="right", padx=(10, 0))

        head_text = tk.Frame(header, bg=p["card"])
        head_text.pack(side="left", fill="both", expand=True)
        self.head_text = head_text

        top_line = tk.Frame(head_text, bg=p["card"])
        top_line.pack(fill="x")
        self.top_line = top_line
        self.ip_label = tk.Label(top_line, text="—", bg=p["card"], fg=p["fg"],
                                 font=self.f_num, anchor="w")
        self.ip_label.pack(side="left", fill="x", expand=True)

        verdict_line = tk.Frame(head_text, bg=p["card"])
        verdict_line.pack(fill="x", pady=(3, 0))
        self.verdict_line = verdict_line
        self.verdict_label = tk.Label(verdict_line, text="等待检测", bg=p["card2"], fg=p["dim"],
                                      font=self.f_ui_s, padx=7, pady=1, anchor="w")
        self.verdict_label.pack(side="left")

        self.sub_label = tk.Label(head_text, text="输入 IP、域名或网址回车，或点「本机」",
                                  bg=p["card"], fg=p["dim"], font=self.f_tiny, anchor="w")
        adaptive_wrap(self.sub_label).pack(fill="x", pady=(3, 0))

        # 卡片内 3px 风险分进度轨（空闲/DNS 时呈柔和分隔线）
        self.divider = tk.Frame(self.card, bg=p["divider"], height=3)
        self.divider.pack(fill="x", padx=14)
        self.divider.pack_propagate(False)
        self.risk_fill = tk.Frame(self.divider, bg=p["divider"], height=3)

        # IP 详情区（键值两栏对齐，空行自动隐藏）
        self.info_frame = tk.Frame(self.card, bg=p["card"])
        self.info_frame.pack(fill="x", padx=14, pady=(10, 0))

        self._info_key_labels = []
        self.error_label = tk.Label(self.info_frame, text="", bg=p["card"], fg=p["red"],
                                    font=self.f_ui, anchor="w", justify="left")
        adaptive_wrap(self.error_label)
        self.geo_row, self.geo_label = self._info_row(self.info_frame, "位置", self.f_ui_b)
        self.net_row, self.net_label = self._info_row(self.info_frame, "网络", self.f_mono)
        self.tz_row, self.tz_label = self._info_row(self.info_frame, "时区", self.f_mono)
        self._set_info_row(self.geo_row, self.geo_label, "")
        self._set_info_row(self.net_row, self.net_label, "")
        self._set_info_row(self.tz_row, self.tz_label, "")

        # 风险药丸区
        self.pills = tk.Frame(self.card, bg=p["card"])
        self.pills.pack(fill="x", padx=14, pady=(10, 12))

        # DNS 文本区（默认隐藏，仅查域名时显示）
        self.dns_box = tk.Text(self.card, bg=p["card"], fg=p["blue"], font=self.f_mono,
                               relief="flat", bd=0, highlightthickness=0, wrap="none", height=1,
                               insertwidth=0, cursor="arrow")
        self.dns_box.configure(state="disabled")

        self.last_result = None
        self._update_mode_hint()
        for w in (self.card, header, head_text, top_line, self.card_badge, self.ip_label,
                  self.verdict_label, self.sub_label, self.info_frame, self.geo_label,
                  self.net_label, self.tz_label, self.dns_box):
            w.bind("<Button-3>", self._context_menu)

    def _apply_home_theme(self):
        p = self.palette
        self.search_row.configure(bg=p["bg"])
        self.entry_holder.configure(bg=p["card"], highlightbackground=p["line"])
        self.entry.configure(bg=p["card"], fg=p["fg"], insertbackground=p["accent"])
        self._clipboard_prompt.configure(bg=p["card"], fg=p["dim"])
        self.go.configure(bg=p["accent"], fg=p["accent_fg"])
        self.btn_self.configure(bg=p["card"], fg=p["muted"], highlightbackground=p["line"])
        self.card.configure(bg=p["card"], highlightbackground=p["line"])
        self.card_header.configure(bg=p["card"])
        self.card_badge.configure(bg=p["card"])
        self.card_badge.set_pack(p.get("icon_pack", ""))
        self.orbit_gauge.set_palette(p, bg=p["card"])
        self.head_text.configure(bg=p["card"])
        self.top_line.configure(bg=p["card"])
        self.verdict_line.configure(bg=p["card"])
        self.ip_label.configure(bg=p["card"], fg=p["fg"])
        self.verdict_label.configure(bg=p["card2"])
        self.sub_label.configure(bg=p["card"], fg=p["dim"])
        self.divider.configure(bg=p["divider"])
        self.info_frame.configure(bg=p["card"])
        for row, klbl in self._info_key_labels:
            row.configure(bg=p["card"])
            klbl.configure(bg=p["card"], fg=p["dim"])
        self.geo_label.configure(bg=p["card"], fg=p["fg"])
        self.net_label.configure(bg=p["card"], fg=p["muted"])
        self.tz_label.configure(bg=p["card"], fg=p["muted"])
        self.error_label.configure(bg=p["card"], fg=p["red"])
        self.pills.configure(bg=p["card"])
        self.dns_box.configure(bg=p["card"], fg=p["blue"])
        level = self.card_badge.level or STATUS_IDLE
        self.status_strip.configure(bg=self._strip_color(level))

    def _info_row(self, parent, key, font):
        p = self.palette
        row = tk.Frame(parent, bg=p["card"])
        klbl = tk.Label(row, text=key, bg=p["card"], fg=p["dim"], font=self.f_ui_s, width=4,
                        anchor="nw")
        klbl.pack(side="left", padx=(0, 8), pady=(1, 0))
        self._info_key_labels.append((row, klbl))
        val = tk.Label(row, text="", bg=p["card"], fg=p["fg"], font=font,
                       anchor="w", justify="left")
        adaptive_wrap(val).pack(side="left", fill="x", expand=True)
        return row, val

    def _set_info_row(self, row, label, text, fg=None):
        if fg is not None:
            label.configure(fg=fg)
        if text:
            label.configure(text=text)
            if not row.winfo_ismapped():
                row.pack(fill="x", pady=(0, 5))
        else:
            label.configure(text="")
            row.pack_forget()

    def _reuse_egress_info(self, info):
        previous = (self._egress or {}).get("info")
        if previous and {k: v for k, v in previous.items() if k not in ("reputation", "diagnostics")} == info:
            return previous
        return info

    @staticmethod
    def _ip_assessment(info, is_self):
        diagnostics = info.get("diagnostics")
        if is_self and diagnostics:
            return diagnostics["risk"]
        env = check_environment(info) if is_self else None
        return assess_ip(info, env, info.get("reputation"))

    def _refresh_ip_assessment(self, info, reputation, diagnostics=None):
        shown = self.last_result
        shown_here = bool(shown and shown["kind"] == "ip" and shown["data"] is info)
        current_egress = (self._egress or {}).get("info") is info
        if not (shown_here or current_egress) or (info.get("diagnostics") and diagnostics is None):
            return
        info["reputation"] = reputation
        if diagnostics is not None:
            info["diagnostics"] = diagnostics
        if shown_here:
            for child in self.pills.winfo_children():
                child.destroy()
            self._render_ip(shown)
        else:
            self._apply_egress(info, self._ip_assessment(info, True))

    def _enrich_ip(self, info, *, use_cache=True):
        if info.get("bogon"):
            return
        previous = info.get("diagnostics")
        if previous and "环境体检" in self._dialogs:
            return

        def done(reputation, error):
            if error is not None or info.get("diagnostics") is not previous:
                return
            if previous:
                if "环境体检" in self._dialogs:
                    return
                risk = assess_ip(info, previous["env"], reputation, previous["probes"])
                self._refresh_ip_assessment(info, reputation, dict(previous, risk=risk, reputation=reputation))
            else:
                self._refresh_ip_assessment(info, reputation)

        run_background(self.root, self.root, lambda: lookup_reputation(info, use_cache=use_cache), done)

    def query_value(self, value):
        self._query_text.set(value)
        self.run_query()

    def _clear_clipboard_hint(self):
        self._clipboard_hint = None
        self._clipboard_prompt.place_forget()

    def _show_clipboard_hint(self, event=None):
        if event is not None and event.widget is not self.root:
            return
        if self.collapsed or self.entry.get() or not self.cfg.get("clipboard_hint", True):
            self._clear_clipboard_hint()
            return
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            self._clear_clipboard_hint()
            return
        candidate = clipboard_candidate(text)
        if self.entry.get() or not self.cfg.get("clipboard_hint", True):
            return
        if not candidate:
            self._clear_clipboard_hint()
            return
        self._clipboard_hint = candidate
        self._clipboard_prompt.configure(text="回车查询剪贴板：" + candidate)
        self._clipboard_prompt.place(x=10, rely=0.5, relwidth=1, width=-20, anchor="w")

    def check_self_ip(self):
        if self.busy:
            self.set_status("上一个查询还没结束", self.palette["accent"])
            return
        self._query_text.set("")
        self._clear_clipboard_hint()
        self.run_query()

    def run_query(self, *, use_clipboard_hint=False):
        if self.busy:
            self.set_status("上一个查询还没结束", self.palette["accent"])
            return
        query = self.entry.get().strip()
        if use_clipboard_hint and not query and self._clipboard_hint:
            query = self._clipboard_hint
            self._query_text.set(query)
        key = self.cfg.get("api_key") or None
        is_self = (query == "")
        is_web = query.lower().startswith(("http://", "https://"))
        self.busy = True
        self.set_status("正在检测本机出口…" if is_self else "查询中…", self.palette["accent"])
        self.card_badge.set_level(STATUS_BUSY)
        self.orbit_gauge.set_state(None, STATUS_BUSY)
        self.status_strip.configure(bg=self.palette["accent"])
        if is_self:
            self.bar_badge.set_level(STATUS_BUSY)

        def work():
            if is_web:
                return {"kind": "web", "query": "", "data": analyze_url(query), "self_check": False}
            if query and not is_ip(query) and looks_like_host(query):
                data = lookup_dns(query, key, use_cache=True)
                return {"kind": "dns", "query": query, "data": data, "self_check": False}
            return {"kind": "ip", "query": query, "data": lookup_assessment_ip(query, key, use_cache=not is_self),
                    "self_check": is_self}

        def done(result, error):
            if error is not None:
                code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                result = {"kind": "error", "query": "网址检测" if is_web else query,
                          "error": "网址检测未完成" if is_web else str(error), "code": code,
                          "self_check": is_self}
            elif result["kind"] == "ip" and is_self:
                result["data"] = self._reuse_egress_info(result["data"])
            self._render(result)
            if result["kind"] == "web" and not result["data"]["skipped"]:
                data = result["data"]
                row = {field: data[field] for field in ("host", "level", "score", "label")}
                self._web_recent.appendleft(dict(row, time=time.time(), alert=False))
            if result["kind"] == "ip":
                self._enrich_ip(result["data"], use_cache=not is_self)
            self._run_next_launch_query()

        run_background(self.root, self.root, work, done)

    def _render(self, result):
        p = self.palette
        self.busy = False
        self.last_result = result
        self._showing_self = bool(result.get("self_check"))
        for child in self.pills.winfo_children():
            child.destroy()
        self._set_dns_text("")

        if result["kind"] == "error":
            self._set_mode_dns(False)
            self.card_badge.set_level(STATUS_RISK)
            self.orbit_gauge.set_state(None, STATUS_RISK)
            self.status_strip.configure(bg=p["red"])
            if result.get("self_check"):
                self.bar_badge.set_level(STATUS_RISK)
                self.orb_icon.set_level(STATUS_RISK)
                self._tray.update(STATUS_RISK, "PureIP\n本机出口检测失败")
            self.ip_label.configure(text="查询失败", fg=p["red"])
            self.verdict_label.configure(text=result["code"] or "ERROR", fg=p["red"])
            self.sub_label.configure(text=result["query"] or "本机出口检测")
            self._set_info_row(self.geo_row, self.geo_label, "")
            self._set_info_row(self.net_row, self.net_label, "")
            self._set_info_row(self.tz_row, self.tz_label, "")
            self.error_label.configure(text=result["error"], fg=p["red"])
            if not self.error_label.winfo_ismapped():
                self.error_label.pack(fill="x", pady=(2, 6))
            self.set_status("失败 · %s" % (result["code"] or "ERROR"), p["red"])
            return

        self.error_label.pack_forget()

        if result["kind"] == "dns":
            self._render_dns(result)
        elif result["kind"] == "web":
            self._render_web(result["data"])
        else:
            self._render_ip(result)
        q = (result.get("query") or "").strip()
        if q and result["kind"] != "web" and q != "网址检测":
            self._save_history(add_history(self.history, q, result["kind"], summarize(result)))

    def _set_mode_dns(self, is_dns):
        if is_dns:
            self.info_frame.pack_forget()
            self.pills.pack_forget()
            if not self.dns_box.winfo_ismapped():
                self.dns_box.pack(fill="both", expand=True, padx=14, pady=(8, 10))
        else:
            self.dns_box.pack_forget()
            if not self.info_frame.winfo_ismapped():
                self.info_frame.pack(fill="x", padx=14, pady=(10, 0))
            if not self.pills.winfo_ismapped():
                self.pills.pack(fill="x", padx=14, pady=(10, 12))

    def _render_ip(self, result):
        p = self.palette
        info = result["data"]
        reputation = info.get("reputation") or build_reputation(info)
        assessment = self._ip_assessment(info, result.get("self_check"))
        level = assessment["level"]
        color = self._level_color(level)

        self._set_mode_dns(False)
        self.status_strip.configure(bg=self._strip_color(level))
        self.card_badge.set_level(level)
        self.orbit_gauge.set_state(assessment["score"], level)
        self.ip_label.configure(text=info.get("ip") or "—", fg=p["fg"])
        self.verdict_label.configure(
            text="%s · %d分" % (assessment["headline"], assessment["score"]),
            bg=p["card2"], fg=color,
        )
        ratio = max(0.04, min(1.0, assessment["score"] / 100.0))
        self.risk_fill.configure(bg=self._strip_color(level))
        self.risk_fill.place(relx=0, rely=0, relwidth=ratio, relheight=1)

        change = None
        if result.get("self_check"):
            change = self._apply_egress(info, assessment)
        elif self._egress is None:
            self.bar_badge.set_level(level)
            self.orb_icon.set_level(level)

        head = []
        if result.get("self_check"):
            head.append("本机出口")
        if info.get("type"):
            head.append(info["type"])
        if reputation["ptr"]:
            head.append("PTR " + clip(reputation["ptr"], 30))
        if info.get("source") == "keyless":
            head.append("免 key")
        self.sub_label.configure(text=clip(" · ".join(head), 46) if head else "")

        if info.get("bogon"):
            self._set_info_row(self.geo_row, self.geo_label, "私有 / 保留地址", fg=p["muted"])
            self._set_info_row(self.net_row, self.net_label, info.get("note") or "无地理位置数据",
                               fg=p["muted"])
            self._set_info_row(self.tz_row, self.tz_label, "")
            self.set_status("bogon · 不消耗额度", p["muted"])
            return

        geo = [x for x in (info.get("cc") or reputation["cc"], info.get("country"), info.get("region"),
                           info.get("city"), info.get("postal")) if x]
        self._set_info_row(self.geo_row, self.geo_label, " · ".join(geo) or "位置未知",
                           fg=p["fg"])

        net = []
        if info.get("org"):
            net.append(info["org"])
        if reputation["asn"]:
            net.append("AS%d" % reputation["asn"])
        if info.get("route"):
            net.append(info["route"])
        net.append(reputation["line_label"])
        self._set_info_row(self.net_row, self.net_label, " · ".join(net) or "网络未知",
                           fg=p["muted"])

        tz = []
        if info.get("tz"):
            tz.append(info["tz"])
        if info.get("tz_abbr"):
            tz.append(info["tz_abbr"])
        if info.get("tz_offset") is not None:
            tz.append(format_tz_offset(info["tz_offset"]))
        if info.get("lat") is not None and info.get("lon") is not None:
            tz.append("%.4f, %.4f" % (info["lat"], info["lon"]))
        self._set_info_row(self.tz_row, self.tz_label, " · ".join(tz), fg=p["muted"])

        flags = {key: bool(signal["hits"]) if signal["reported"] else None
                 for key, signal in reputation["signals"].items()}
        pairs = [
            ("VPN", flags["vpn"], STATUS_RISK),
            ("代理", flags["proxy"], STATUS_RISK),
            ("Tor", flags["tor"], STATUS_RISK),
            ("托管", reputation["is_datacenter"] or flags["hosting"], STATUS_WARN),
        ]
        if flags["relay"]:
            pairs.append(("中继", True, STATUS_WARN))
        if flags["threat"]:
            pairs.append(("威胁", True, STATUS_RISK))
        if flags["abuser"]:
            pairs.append(("滥用", True, STATUS_RISK))
        if flags["attacker"]:
            pairs.append(("攻击源", True, STATUS_RISK))
        for name, value, severity in pairs:
            self._pill(name, value, severity)

        if change is None:
            mode = {"keyed": "带 key", "public": "公开源兜底"}.get(info.get("source"), "免 key")
            self.set_status("%s · %s" % (assessment["headline"], mode), color)

    def _render_dns(self, result):
        p = self.palette
        data = result["data"]
        self._set_mode_dns(True)
        self.status_strip.configure(bg=p["blue"])
        self.card_badge.set_level(STATUS_IDLE)
        self.ip_label.configure(text=data.get("query") or result["query"], fg=p["blue"])
        total = sum(len(v) for v in (data.get("records") or {}).values())
        self.verdict_label.configure(text="DNS · %d 条" % total, bg=p["card2"], fg=p["blue"])
        self.risk_fill.place_forget()
        bits = ["DNS"]
        if data.get("type"):
            bits.append(data["type"])
        if data.get("ptr"):
            bits.append("PTR " + data["ptr"])
        if data.get("forward_confirmed") is not None:
            bits.append("正向确认 " + ("✓" if data["forward_confirmed"] else "✗"))
        self.sub_label.configure(text=" · ".join(bits))
        lines = []
        for rtype, rows in dns_lines(data, 6):
            lines.append("%-5s %s" % (rtype, rows[0] if rows else ""))
            for extra in rows[1:]:
                lines.append("      %s" % extra)
        self._set_dns_text("\n".join(lines) or "没有记录")
        self.set_status("DNS 记录 %d 条 · %s" % (
            total, "带 key" if self.cfg.get("api_key") else "免 key"), p["green_fg"])

    def _render_web(self, data):
        self._set_mode_dns(True)
        level = data["level"]
        color = self._level_color(level)
        self.card_badge.set_level(level)
        self.orbit_gauge.set_state(data["score"], level)
        self.status_strip.configure(bg=self._strip_color(level))
        self.ip_label.configure(text=clip(data["host"], 34) or "网址检测", fg=color)
        self.verdict_label.configure(text="%s · %d分" % (data["headline"], data["score"]),
                                    bg=self.palette["card2"], fg=color)
        self.risk_fill.configure(bg=self._strip_color(level))
        self.risk_fill.place(relx=0, rely=0, relwidth=max(0.04, data["score"] / 100), relheight=1)
        self.sub_label.configure(text="网页护盾 · " + (data["scheme"].upper() or "手动检测"))
        self._set_dns_text("\n".join(web_guard_lines(data)))
        self.set_status("网页检测 · " + data["label"], color)

    def _set_dns_text(self, text):
        box = self.dns_box
        box.configure(state="normal")
        box.delete("1.0", "end")
        if text:
            box.insert("1.0", text)
        box.configure(state="disabled")

    def _pill(self, name, value, severity=STATUS_RISK):
        if value is None:
            return
        p = self.palette
        if value:
            if severity == STATUS_WARN:
                bg, fg = p["warn"], "#1a1200"
            else:
                bg, fg = p["red"], "#ffffff"
        else:
            bg, fg = p["card2"], p["dim"]
        label = tk.Label(self.pills, text="%s %s" % (name, "✓" if value else "×"),
                         bg=bg, fg=fg, font=self.f_tiny, padx=8, pady=3)
        label.pack(side="left", padx=(0, 6))

    def copy_result(self):
        if self.last_result:
            self._clipboard(copy_text(self.last_result))

    def _context_menu(self, event):
        """结果区右键菜单。"""
        p = self.palette
        result = self.last_result
        menu = context_menu(self.root, p)
        ip = None
        if result and result.get("kind") == "ip":
            ip = (result.get("data") or {}).get("ip")
        if ip:
            menu.add_command(label="复制 IP", command=lambda: self._clipboard(ip))
            info = result["data"]
            loc = " ".join(x for x in (info.get("cc"), info.get("country"),
                                       info.get("city")) if x)
            if loc:
                menu.add_command(label="复制位置", command=lambda: self._clipboard(loc))
            menu.add_command(label="复制完整结果", command=self.copy_result)
            menu.add_separator()
            menu.add_command(label="打开环境体检", command=self.open_diagnostics)
            menu.add_command(label="在浏览器打开 (ipinfo.dkly.net)",
                             command=lambda: self._open_url(HOST + "/" + urllib.parse.quote(ip)))
        else:
            menu.add_command(label="复制结果", command=self.copy_result)
            if result and result.get("kind") == "web" and result["data"]["host"]:
                menu.add_command(label="信任网页域名",
                                 command=lambda: self.trust_web_guard_host(result["data"]["host"]))
            menu.add_separator()
            menu.add_command(label="打开环境体检", command=self.open_diagnostics)
        self._menu_open = True
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._menu_open = False
            menu.grab_release()

    def _open_url(self, url):
        try:
            import webbrowser
            webbrowser.open(url)
            self.set_status("已在浏览器打开", self.palette["green_fg"])
        except Exception as exc:
            self.set_status("打开失败：%s" % exc, self.palette["red"])

    def _update_mode_hint(self):
        p = self.palette
        if self.cfg.get(KEY_DECRYPT_FAILED):
            self.set_status("已保存的 API key 无法解密，请重新填写", p["red"])
        elif self.cfg.get("api_key"):
            self.set_status("就绪 · 已配置 API key", p["green_fg"])
        else:
            self.set_status("就绪 · 免 Key 模式", p["dim"])
