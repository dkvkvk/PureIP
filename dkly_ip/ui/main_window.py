import threading
import tkinter as tk
import urllib.parse
from collections import deque
from queue import Empty
from tkinter import messagebox

from ..api import ApiError, HOST, lookup_dns, lookup_ip
from ..config import (KEY_DECRYPT_FAILED, add_history, alert_on_risk_enabled,
                      auto_check_self_enabled, close_to_tray_enabled, global_hotkey_enabled,
                      load_config, load_history, monitor_interval_seconds, save_config,
                      save_history)
from ..formatting import copy_text, dns_lines, format_tz_offset, summarize
from ..status import (CONN_LABEL, STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK,
                      STATUS_WARN, assess_ip, detect_egress_change, format_bar_summary,
                      format_tray_tooltip)
from ..validate import clipboard_candidate, is_ip, looks_like_host
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED, GlobalHotkey
from ..win_tray import SUPPORTED as TRAY_SUPPORTED, SystemTray
from .dialogs import Dialogs
from .geometry import restored_geometry, screen_bounds
from .theme import ACCENT, BG, BLUE, CARD, CARD2, DIM, FG, GREEN, LINE, MUTED, RED, font_factory
from .widgets import StatusBadge, run_background, set_icon


LEVEL_COLOR = {
    STATUS_CLEAN: GREEN,
    STATUS_WARN: ACCENT,
    STATUS_RISK: RED,
    STATUS_BUSY: ACCENT,
    STATUS_IDLE: DIM,
}


class App(Dialogs):
    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        self.history = load_history()
        self.busy = False
        self.collapsed = False
        self.topmost = bool(self.cfg.get("topmost", True))
        self._drag = (0, 0)
        self._dialogs = {}
        self._clipboard_hint = None
        self._launch_queries = deque()
        self._hotkey_pressed = threading.Event()
        self._hotkey = GlobalHotkey(self._hotkey_pressed.set)
        self._hotkey_poll = None
        self._tray = SystemTray()
        self._tray_poll = None
        self._monitor_job = None
        self._egress = None
        self._showing_self = False

        root.title("dkly IP Terminal")
        root.overrideredirect(True)
        root.configure(bg=LINE)
        root.attributes("-topmost", self.topmost)
        geo, self._expanded_height = restored_geometry(
            self.cfg.get("geometry"),
            (root.winfo_screenwidth(), root.winfo_screenheight()),
            screen_bounds(root),
        )
        root.geometry(geo)
        root.minsize(360, 34)
        set_icon(root)

        make_font = font_factory(root)
        self.f_num = make_font("Consolas", 15, "bold")
        self.f_big = make_font("Consolas", 13, "bold")
        self.f_ui = make_font("Microsoft YaHei UI", 9)
        self.f_ui_b = make_font("Microsoft YaHei UI", 9, "bold")
        self.f_mono = make_font("Consolas", 9)
        self.f_tiny = make_font("Consolas", 8)

        self._start_tray()
        self._build()
        root.bind("<Escape>", lambda e: self.collapse(True))
        root.bind("<FocusIn>", self._show_clipboard_hint)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.entry.focus_set()
        self._update_global_hotkey()
        self._schedule_monitor()

    # -------------------------------------------------- 结构

    def _build(self):
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=1, pady=1)
        self.wrap = wrap

        bar = tk.Frame(wrap, bg=CARD, height=32)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        self.bar = bar
        bar.bind("<Button-1>", self._drag_start)
        bar.bind("<B1-Motion>", self._drag_move)

        self.bar_badge = StatusBadge(bar, size=14, bg=CARD, level=STATUS_IDLE)
        self.bar_badge.pack(side="left", padx=(10, 6), pady=9)
        self.title_label = tk.Label(bar, text="DKLY IP TERMINAL", bg=CARD, fg=MUTED,
                                    font=self.f_tiny, anchor="w")
        self.title_label.pack(side="left", fill="x", expand=True)
        for widget in (self.bar_badge, self.title_label):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)
            widget.bind("<Double-Button-1>", lambda e: self.toggle_topmost())

        self.btn_close = self._bar_button(bar, "✕", self.on_close_button, RED)
        self.btn_min = self._bar_button(bar, "—", self.collapse, MUTED)
        self.btn_tray = None
        if self._tray.active:
            self.btn_tray = self._bar_button(bar, "⌄", self.hide_to_tray, MUTED)
        self.btn_pin = self._bar_button(bar, "📌" if self.topmost else "📍", self.toggle_topmost,
                                        ACCENT if self.topmost else DIM)

        body = tk.Frame(wrap, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(10, 10))
        self.body = body

        row = tk.Frame(body, bg=BG)
        row.pack(fill="x")
        holder = tk.Frame(row, bg=CARD2, highlightthickness=1, highlightbackground=LINE)
        holder.pack(side="left", fill="x", expand=True)
        self._query_text = tk.StringVar(master=self.root)
        self.entry = tk.Entry(holder, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                              font=self.f_mono, bd=0, highlightthickness=0,
                              textvariable=self._query_text)
        self.entry.pack(fill="x", padx=9, pady=6)
        self.entry.bind("<Return>", lambda e: self.run_query(use_clipboard_hint=True))
        self.entry.bind("<Button-1>", lambda e: self.entry.focus_force())
        self.entry.bind("<FocusIn>", lambda e: holder.configure(highlightbackground=ACCENT))
        self.entry.bind("<FocusOut>", lambda e: holder.configure(highlightbackground=LINE))
        self.entry.bind("<BackSpace>", lambda e: self._clear_clipboard_hint())
        self.entry.bind("<Delete>", lambda e: self._clear_clipboard_hint())
        self._clipboard_prompt = tk.Label(holder, bg=CARD2, fg=MUTED, font=self.f_mono,
                                          bd=0, padx=0, pady=0, anchor="w", cursor="xterm")
        self._clipboard_prompt.bind("<Button-1>", lambda e: self.entry.focus_force())
        self._query_text.trace_add("write", lambda *_: self._clear_clipboard_hint())

        self.go = tk.Label(row, text="查询", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                           padx=12, pady=6, cursor="hand2")
        self.go.pack(side="left", padx=(8, 0))
        self.go.bind("<Button-1>", lambda e: self.run_query())

        self.btn_self = tk.Label(row, text="本机", bg=CARD2, fg=MUTED, font=self.f_ui,
                                 padx=9, pady=6, cursor="hand2")
        self.btn_self.pack(side="left", padx=(6, 0))
        self.btn_self.bind("<Button-1>", lambda e: self.check_self_ip())
        self.btn_self.bind("<Enter>", lambda e: self.btn_self.configure(fg=FG))
        self.btn_self.bind("<Leave>", lambda e: self.btn_self.configure(fg=MUTED))

        self.card = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        self.card.pack(fill="both", expand=True, pady=(10, 8))

        header = tk.Frame(self.card, bg=CARD)
        header.pack(fill="x", padx=12, pady=(10, 0))
        self.card_badge = StatusBadge(header, size=34, bg=CARD, level=STATUS_IDLE)
        self.card_badge.pack(side="left", padx=(0, 10), pady=2)

        header_text = tk.Frame(header, bg=CARD)
        header_text.pack(side="left", fill="x", expand=True)
        self.ip_label = tk.Label(header_text, text="—", bg=CARD, fg=FG,
                                 font=self.f_num, anchor="w")
        self.ip_label.pack(fill="x")
        self.verdict_label = tk.Label(header_text, text="等待检测本机出口或手动查询",
                                      bg=CARD, fg=DIM, font=self.f_ui_b, anchor="w")
        self.verdict_label.pack(fill="x")

        self.sub_label = tk.Label(self.card, text="输入 IP 或域名回车，或点「本机」检测出口纯净度",
                                  bg=CARD, fg=DIM, font=self.f_mono, anchor="w", justify="left")
        self.sub_label.pack(fill="x", padx=12, pady=(4, 0))

        self.geo_label = tk.Label(self.card, text="", bg=CARD, fg=ACCENT, font=self.f_ui_b,
                                  anchor="w", justify="left", wraplength=430)
        self.geo_label.pack(fill="x", padx=12, pady=(6, 0))
        self.net_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                  anchor="w", justify="left", wraplength=430)
        self.net_label.pack(fill="x", padx=12, pady=(2, 0))
        self.tz_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                 anchor="w", justify="left", wraplength=430)
        self.tz_label.pack(fill="x", padx=12, pady=(2, 0))

        self.pills = tk.Frame(self.card, bg=CARD)
        self.pills.pack(fill="x", padx=10, pady=(7, 0))

        self.dns_box = tk.Text(self.card, bg=CARD, fg=BLUE, font=self.f_mono, relief="flat",
                               bd=0, highlightthickness=0, wrap="none", height=1,
                               insertwidth=0, cursor="arrow")
        self.dns_box.pack(fill="both", expand=True, padx=(12, 6), pady=(6, 8))
        self.dns_box.configure(state="disabled")

        foot = tk.Frame(body, bg=BG)
        foot.pack(fill="x")
        self.status = tk.Label(foot, text="就绪 · 免 key 模式", bg=BG, fg=DIM, font=self.f_tiny,
                               anchor="w")
        self.status.pack(side="left")
        self.copy = tk.Label(foot, text="复制", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        self.copy.pack(side="right")
        self.copy.bind("<Button-1>", lambda e: self.copy_result())
        gear = tk.Label(foot, text="设置", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        gear.pack(side="right", padx=(0, 12))
        gear.bind("<Button-1>", lambda e: self.open_settings())
        helpbtn = tk.Label(foot, text="帮助", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        helpbtn.pack(side="right", padx=(0, 10))
        helpbtn.bind("<Button-1>", lambda e: self.open_help())
        histbtn = tk.Label(foot, text="历史", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        histbtn.pack(side="right", padx=(0, 10))
        histbtn.bind("<Button-1>", lambda e: self.open_history())
        bulkbtn = tk.Label(foot, text="批量", bg=BG, fg=DIM, font=self.f_tiny, cursor="hand2")
        bulkbtn.pack(side="right", padx=(0, 10))
        bulkbtn.bind("<Button-1>", lambda e: self.open_bulk())

        self.last_result = None
        self._update_mode_hint()
        self.card.bind("<Configure>", lambda e: self._sync_wrap())
        self.root.bind("<Configure>", lambda e: self._sync_wrap())
        for w in (self.card, header, header_text, self.card_badge, self.ip_label,
                  self.verdict_label, self.sub_label, self.geo_label,
                  self.net_label, self.tz_label, self.dns_box):
            w.bind("<Button-3>", self._context_menu)

    def _bar_button(self, parent, text, command, color):
        label = tk.Label(parent, text=text, bg=CARD, fg=color, font=self.f_tiny, padx=7,
                         cursor="hand2")
        label.pack(side="right", padx=(0, 2))
        label.bind("<Button-1>", lambda e: command())
        label.bind("<Enter>", lambda e: label.configure(bg=CARD2))
        label.bind("<Leave>", lambda e: label.configure(bg=CARD))
        return label

    # -------------------------------------------------- 窗口行为与托盘

    def _start_tray(self):
        if not TRAY_SUPPORTED:
            return
        if self._tray.start():
            self._tray_poll = self.root.after(50, self._poll_tray_actions)

    def _poll_tray_actions(self):
        self._tray_poll = self.root.after(50, self._poll_tray_actions)
        while True:
            try:
                action = self._tray.actions.get_nowait()
            except Empty:
                break
            if action == "show":
                self.activate()
            elif action == "check_self":
                self.check_self_ip()
            elif action == "copy_self":
                if self._egress and self._egress.get("ip"):
                    self._clipboard(self._egress["ip"])
                else:
                    self.set_status("尚未获取本机 IP", MUTED)
            elif action == "quit":
                self.quit()
                return

    def stop_tray(self):
        if self._tray_poll is not None:
            self.root.after_cancel(self._tray_poll)
            self._tray_poll = None
        self._tray.stop()

    def hide_to_tray(self):
        if self._tray.active:
            self.root.withdraw()

    def on_close_button(self):
        if close_to_tray_enabled(self.cfg) and self._tray.active:
            self.hide_to_tray()
        else:
            self.quit()

    def _drag_start(self, event):
        self._drag = (event.x_root - self.root.winfo_x(), event.y_root - self.root.winfo_y())

    def _drag_move(self, event):
        x = event.x_root - self._drag[0]
        y = event.y_root - self._drag[1]
        self.root.geometry("+%d+%d" % (x, y))

    def _sync_wrap(self):
        width = max(180, self.root.winfo_width() - 40)
        for label in (self.geo_label, self.net_label, self.tz_label):
            label.configure(wraplength=width)

    def _refresh_bar_title(self):
        if self.collapsed and self._egress is not None:
            text = format_bar_summary(self._egress["info"], self._egress["assessment"])
            color = LEVEL_COLOR.get(self._egress["level"], MUTED)
            self.title_label.configure(text=text, fg=color)
        else:
            self.title_label.configure(text="DKLY IP TERMINAL", fg=MUTED)

    def toggle_topmost(self):
        self.topmost = not self.topmost
        self.root.attributes("-topmost", self.topmost)
        for win in self._dialogs.values():
            win.attributes("-topmost", self.topmost)
        self.btn_pin.configure(text="📌" if self.topmost else "📍",
                               fg=ACCENT if self.topmost else DIM)
        self._save_geometry()

    def collapse(self, state=None):
        state = not self.collapsed if state is None else state
        if state == self.collapsed:
            return
        self.root.update_idletasks()
        self.collapsed = state
        if self.collapsed:
            self._expanded_height = max(200, self.root.winfo_height())
            self.body.pack_forget()
            self.root.geometry("%dx34" % max(200, self.root.winfo_width()))
            self.btn_min.configure(text="▢")
        else:
            self.body.pack(fill="both", expand=True, padx=12, pady=(10, 10))
            self.root.geometry("%dx%d" % (max(360, self.root.winfo_width()), self._expanded_height))
            self.btn_min.configure(text="—")
            self.entry.focus_set()
        self._refresh_bar_title()

    def quit(self):
        self.stop_monitor()
        self.stop_global_hotkey()
        self.stop_tray()
        if not self._save_geometry():
            messagebox.showerror("配置保存失败", "本次窗口设置未能保存。", parent=self.root)
        self.root.destroy()

    def activate(self):
        self.collapse(False)
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self.entry.focus_set()
        if self.cfg.get("clipboard_hint", True):
            self._show_clipboard_hint()

    def handle_launch(self, args, *, activate=False, initial=False):
        if activate:
            self.activate()
        for flag, open_dialog in (("--help-window", self.open_help), ("--bulk", self.open_bulk),
                                  ("--history", self.open_history)):
            if flag in args:
                open_dialog()
        if args and args[0] and not args[0].startswith("-"):
            self._launch_queries.append(args[0])
            self._run_next_launch_query()
        elif initial and auto_check_self_enabled(self.cfg):
            self.check_self_ip()

    def _run_next_launch_query(self):
        if not self.busy and self._launch_queries:
            self._query_text.set(self._launch_queries.popleft())
            self.run_query()

    def _update_global_hotkey(self):
        if not HOTKEY_SUPPORTED:
            return
        if not global_hotkey_enabled(self.cfg):
            self.stop_global_hotkey()
        elif not self._hotkey.start():
            message = "全局快捷键 Ctrl+Alt+I 已被占用"
            if self.cfg.get(KEY_DECRYPT_FAILED):
                message = self.status.cget("text") + "\n" + message
            self.set_status(message, ACCENT)
        elif self._hotkey_poll is None:
            self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)

    def _poll_global_hotkey(self):
        # 由 Tk 线程调度，Windows 消息线程只设置 Event。
        self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)
        if self._hotkey_pressed.is_set():
            self._hotkey_pressed.clear()
            self.activate()

    def stop_global_hotkey(self):
        if self._hotkey_poll is not None:
            self.root.after_cancel(self._hotkey_poll)
            self._hotkey_poll = None
        self._hotkey.stop()
        self._hotkey_pressed.clear()

    # -------------------------------------------------- 本机出口巡检

    def stop_monitor(self):
        if self._monitor_job is not None:
            self.root.after_cancel(self._monitor_job)
            self._monitor_job = None

    def _schedule_monitor(self):
        self.stop_monitor()
        interval = monitor_interval_seconds(self.cfg)
        if interval > 0:
            self._monitor_job = self.root.after(interval * 1000, self._run_monitor_check)

    def _run_monitor_check(self):
        self._monitor_job = None
        self._schedule_monitor()
        if self.busy:
            return
        key = self.cfg.get("api_key") or None

        def done(info, error):
            if error is not None:
                self.bar_badge.set_level(STATUS_RISK)
                self._tray.update(STATUS_RISK, "dkly IP Terminal\n本机出口检测失败")
                return
            assessment = assess_ip(info)
            self._apply_egress(info, assessment)
            if self.last_result is None or self._showing_self:
                self._render({"kind": "ip", "query": "", "data": info, "self_check": True})

        run_background(self.root, self.root, lambda: lookup_ip("", key), done)

    def _apply_egress(self, info, assessment):
        change = detect_egress_change(self._egress, info, assessment)
        level = assessment["level"]
        self._egress = {
            "ip": info.get("ip") or "",
            "cc": info.get("cc") or "",
            "level": level,
            "info": info,
            "assessment": assessment,
        }
        self.bar_badge.set_level(level)
        set_icon(self.root, level)
        self._tray.update(level, format_tray_tooltip(info, assessment))
        self._refresh_bar_title()
        if change is not None:
            self.set_status(change["message"], LEVEL_COLOR.get(level, ACCENT))
            if change["became_risk"] and alert_on_risk_enabled(self.cfg):
                self._tray.notify("出口 IP 存在风险",
                                  "%s\n%s" % (change["message"], assessment["headline"]),
                                  level=STATUS_RISK)
        return change

    def _save_geometry(self):
        self.root.update_idletasks()
        height = self._expanded_height if self.collapsed else self.root.winfo_height()
        geometry = "%dx%d+%d+%d" % (
            self.root.winfo_width(), height,
            self.root.winfo_x(), self.root.winfo_y())
        return self._save_config(dict(self.cfg, geometry=geometry, topmost=self.topmost))

    def _save_config(self, cfg):
        try:
            save_config(cfg)
        except OSError:
            self.set_status("配置保存失败", RED)
            return False
        self.cfg = cfg
        return True

    def _save_history(self, items):
        try:
            save_history(items)
        except OSError:
            self.set_status("历史保存失败", RED)
            return False
        self.history = items
        return True

    # -------------------------------------------------- 查询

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
        # Tk may process a pending edit or Return while fetching the clipboard.
        if self.entry.get() or not self.cfg.get("clipboard_hint", True):
            return
        if not candidate:
            self._clear_clipboard_hint()
            return
        self._clipboard_hint = candidate
        self._clipboard_prompt.configure(text="回车查询剪贴板：" + candidate)
        self._clipboard_prompt.place(x=9, rely=0.5, relwidth=1, width=-18, anchor="w")

    def check_self_ip(self):
        if self.busy:
            self.set_status("上一个查询还没结束", ACCENT)
            return
        self._query_text.set("")
        self._clear_clipboard_hint()
        self.run_query()

    def run_query(self, *, use_clipboard_hint=False):
        if self.busy:
            self.set_status("上一个查询还没结束", ACCENT)
            return
        query = self.entry.get().strip()
        if use_clipboard_hint and not query and self._clipboard_hint:
            query = self._clipboard_hint
            self._query_text.set(query)
        key = self.cfg.get("api_key") or None
        is_self = (query == "")
        self.busy = True
        self.set_status("正在检测本机出口…" if is_self else "查询中…", ACCENT)
        self.card_badge.set_level(STATUS_BUSY)
        if is_self:
            self.bar_badge.set_level(STATUS_BUSY)

        def work():
            if query and not is_ip(query) and looks_like_host(query):
                data = lookup_dns(query, key)
                return {"kind": "dns", "query": query, "data": data, "self_check": False}
            return {"kind": "ip", "query": query, "data": lookup_ip(query, key),
                    "self_check": is_self}

        def done(result, error):
            if error is not None:
                code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                result = {"kind": "error", "query": query, "error": str(error), "code": code,
                          "self_check": is_self}
            self._render(result)
            self._run_next_launch_query()

        run_background(self.root, self.root, work, done)

    def _render(self, result):
        self.busy = False
        self.last_result = result
        self._showing_self = bool(result.get("self_check"))
        for child in self.pills.winfo_children():
            child.destroy()
        self._set_dns_text("")

        if result["kind"] == "error":
            self.card_badge.set_level(STATUS_RISK)
            if result.get("self_check"):
                self.bar_badge.set_level(STATUS_RISK)
                self._tray.update(STATUS_RISK, "dkly IP Terminal\n本机出口检测失败")
            self.ip_label.configure(text="查询失败", fg=RED)
            self.verdict_label.configure(text=result["error"], fg=RED)
            self.sub_label.configure(text="%s" % (result["query"] or "本机出口检测"))
            self.geo_label.configure(text="")
            self.net_label.configure(text="")
            self.tz_label.configure(text="")
            self.set_status("失败 · %s" % (result["code"] or "ERROR"), RED)
            return

        if result["kind"] == "dns":
            self._render_dns(result)
        else:
            self._render_ip(result)
        # 记入历史（本机公网/私有查询也记查询串）
        q = (result.get("query") or "").strip()
        if q:
            self._save_history(add_history(self.history, q, result["kind"], summarize(result)))

    def _render_ip(self, result):
        info = result["data"]
        assessment = assess_ip(info)
        level = assessment["level"]
        color = LEVEL_COLOR.get(level, FG)

        self._hide_ip_rows(False)
        self.card_badge.set_level(level)
        self.ip_label.configure(text=info.get("ip") or "—", fg=FG)
        self.verdict_label.configure(text=assessment["headline"], fg=color)

        change = None
        if result.get("self_check"):
            change = self._apply_egress(info, assessment)
        elif self._egress is None:
            self.bar_badge.set_level(level)

        head = []
        if result.get("self_check"):
            head.append("本机出口")
        if info.get("type"):
            head.append(info["type"])
        if info.get("hostname"):
            head.append("PTR " + info["hostname"])
        if info.get("source") == "keyless":
            head.append("免 key")
        self.sub_label.configure(text="  ·  ".join(head) or "")

        if info.get("bogon"):
            self.geo_label.configure(text="私有 / 保留地址", fg=MUTED)
            self.net_label.configure(text=info.get("note") or "无地理位置数据")
            self.tz_label.configure(text="")
            self.set_status("bogon · 不消耗额度", MUTED)
            return

        geo = []
        if info.get("cc"):
            geo.append(info["cc"])
        if info.get("country"):
            geo.append(info["country"])
        if info.get("region"):
            geo.append(info["region"])
        if info.get("city"):
            geo.append(info["city"])
        if info.get("postal"):
            geo.append(info["postal"])
        self.geo_label.configure(text=" · ".join(geo) or "位置未知", fg=ACCENT)

        net = []
        if info.get("org"):
            net.append(info["org"])
        if info.get("asn"):
            net.append("AS%d" % info["asn"])
        if info.get("route"):
            net.append(info["route"])
        ctype = CONN_LABEL.get(info.get("conn_type") or "")
        if ctype:
            net.append(ctype)
        self.net_label.configure(text=" · ".join(net) or "网络未知")

        tz = []
        if info.get("tz"):
            tz.append(info["tz"])
        if info.get("tz_abbr"):
            tz.append(info["tz_abbr"])
        if info.get("tz_offset") is not None:
            tz.append(format_tz_offset(info["tz_offset"]))
        if info.get("lat") is not None and info.get("lon") is not None:
            tz.append("%.4f, %.4f" % (info["lat"], info["lon"]))
        self.tz_label.configure(text=" · ".join(tz))

        sec = info.get("sec") or {}
        pairs = [
            ("VPN", sec.get("vpn"), STATUS_RISK),
            ("代理", sec.get("proxy"), STATUS_RISK),
            ("Tor", sec.get("tor"), STATUS_RISK),
            ("托管", sec.get("hosting"), STATUS_WARN),
        ]
        if sec.get("relay"):
            pairs.append(("中继", True, STATUS_WARN))
        if sec.get("threat"):
            pairs.append(("威胁", True, STATUS_RISK))
        if sec.get("abuser"):
            pairs.append(("滥用", True, STATUS_RISK))
        if sec.get("attacker"):
            pairs.append(("攻击源", True, STATUS_RISK))
        for name, value, severity in pairs:
            self._pill(name, value, severity)

        if change is None:
            mode = "带 key 完整数据" if info.get("source") == "keyed" else "免 key 精简数据"
            self.set_status("%s · %s" % (assessment["headline"], mode), color)

    def _hide_ip_rows(self, hide):
        specs = [
            (self.geo_label, 12, (6, 0)),
            (self.net_label, 12, (2, 0)),
            (self.tz_label, 12, (2, 0)),
            (self.pills, 10, (7, 0)),
        ]
        for widget, padx, pady in specs:
            if hide:
                widget.pack_forget()
            else:
                widget.pack(fill="x", before=self.dns_box, padx=padx, pady=pady)

    def _render_dns(self, result):
        data = result["data"]
        self._hide_ip_rows(True)
        self.card_badge.set_level(STATUS_IDLE)
        self.ip_label.configure(text=data.get("query") or result["query"], fg=BLUE)
        total = sum(len(v) for v in (data.get("records") or {}).values())
        self.verdict_label.configure(text="DNS 记录 %d 条" % total, fg=BLUE)
        bits = ["DNS"]
        if data.get("type"):
            bits.append(data["type"])
        if data.get("ptr"):
            bits.append("PTR " + data["ptr"])
        if data.get("forward_confirmed") is not None:
            bits.append("正向确认 " + ("✓" if data["forward_confirmed"] else "✗"))
        self.sub_label.configure(text="  ·  ".join(bits))
        self.geo_label.configure(text="")
        self.net_label.configure(text="")
        self.tz_label.configure(text="")
        lines = []
        for rtype, rows in dns_lines(data, 6):
            lines.append("%-5s %s" % (rtype, rows[0] if rows else ""))
            for extra in rows[1:]:
                lines.append("      %s" % extra)
        self._set_dns_text("\n".join(lines) or "没有记录")
        self.set_status("DNS 记录 %d 条 · %s" % (
            total, "带 key" if self.cfg.get("api_key") else "免 key"), GREEN)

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
        if value:
            if severity == STATUS_WARN:
                bg, fg = ACCENT, "#1a1200"
            else:
                bg, fg = RED, "#ffffff"
        else:
            bg, fg = CARD2, DIM
        label = tk.Label(self.pills, text="%s %s" % (name, "✓" if value else "×"),
                         bg=bg, fg=fg, font=self.f_tiny, padx=6, pady=1)
        label.pack(side="left", padx=(0, 5))

    def set_status(self, text, color=MUTED):
        self.status.configure(text=text, fg=color)

    def copy_result(self):
        if self.last_result:
            self._clipboard(copy_text(self.last_result))

    def _clipboard(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("已复制到剪贴板", GREEN)

    def _context_menu(self, event):
        """结果区右键菜单。"""
        result = self.last_result
        menu = tk.Menu(self.root, tearoff=0, bg=CARD2, fg=FG,
                       activebackground=ACCENT, activeforeground="#1a1200")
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
            menu.add_command(label="在浏览器打开 (ipinfo.dkly.net)",
                             command=lambda: self._open_url(HOST + "/" + urllib.parse.quote(ip)))
        else:
            menu.add_command(label="复制结果", command=self.copy_result)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _open_url(self, url):
        try:
            import webbrowser
            webbrowser.open(url)
            self.set_status("已在浏览器打开", GREEN)
        except Exception as exc:
            self.set_status("打开失败：%s" % exc, RED)

    # -------------------------------------------------- 设置

    def _update_mode_hint(self):
        if self.cfg.get(KEY_DECRYPT_FAILED):
            self.set_status("已保存的 API key 无法解密，请重新填写", RED)
        elif self.cfg.get("api_key"):
            self.set_status("就绪 · 已配置 API key（完整数据 + DNS 额度）", GREEN)
        else:
            self.set_status("就绪 · 免 key 模式", DIM)
