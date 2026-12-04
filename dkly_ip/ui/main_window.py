import threading
import tkinter as tk
import urllib.parse
from collections import deque
from tkinter import messagebox

from ..api import ApiError, HOST, lookup_dns, lookup_ip
from ..config import (KEY_DECRYPT_FAILED, add_history, global_hotkey_enabled, load_config,
                      load_history, save_config, save_history)
from ..formatting import copy_text, dns_lines, format_tz_offset, summarize
from ..validate import clipboard_candidate, is_ip, looks_like_host
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED, GlobalHotkey
from .dialogs import Dialogs
from .geometry import restored_geometry, screen_bounds
from .theme import ACCENT, BG, BLUE, CARD, CARD2, DIM, FG, GREEN, LINE, MUTED, RED, font_factory
from .widgets import run_background, set_icon


CONN_LABEL = {
    "isp": "家庭/ISP",
    "business": "企业",
    "hosting": "机房托管",
    "education": "教育网",
    "government": "政府",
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

        self._build()
        root.bind("<Escape>", lambda e: self.collapse(True))
        root.bind("<FocusIn>", self._show_clipboard_hint)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.entry.focus_set()
        self._update_global_hotkey()

    # -------------------------------------------------- 结构

    def _build(self):
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=1, pady=1)
        self.wrap = wrap

        bar = tk.Frame(wrap, bg=CARD, height=32)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        self.bar = bar
        for widget in (bar,):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)

        self.dot = tk.Label(bar, text="●", bg=CARD, fg=DIM, font=self.f_tiny)
        self.dot.pack(side="left", padx=(10, 4))
        title = tk.Label(bar, text="DKLY IP TERMINAL", bg=CARD, fg=MUTED, font=self.f_tiny)
        title.pack(side="left")
        for widget in (self.dot, title):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)
            widget.bind("<Double-Button-1>", lambda e: self.toggle_topmost())

        self.btn_close = self._bar_button(bar, "✕", self.quit, RED)
        self.btn_min = self._bar_button(bar, "—", self.collapse, MUTED)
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
                           padx=14, pady=6, cursor="hand2")
        self.go.pack(side="left", padx=(8, 0))
        self.go.bind("<Button-1>", lambda e: self.run_query())

        self.card = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        self.card.pack(fill="both", expand=True, pady=(10, 8))

        self.ip_label = tk.Label(self.card, text="—", bg=CARD, fg=FG, font=self.f_num, anchor="w")
        self.ip_label.pack(fill="x", padx=12, pady=(10, 0))
        self.sub_label = tk.Label(self.card, text="输入 IP 或域名，回车查询", bg=CARD, fg=DIM,
                                  font=self.f_mono, anchor="w", justify="left")
        self.sub_label.pack(fill="x", padx=12, pady=(1, 0))

        self.geo_label = tk.Label(self.card, text="", bg=CARD, fg=ACCENT, font=self.f_ui_b,
                                  anchor="w", justify="left", wraplength=430)
        self.geo_label.pack(fill="x", padx=12, pady=(7, 0))
        self.net_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                  anchor="w", justify="left", wraplength=430)
        self.net_label.pack(fill="x", padx=12, pady=(2, 0))
        self.tz_label = tk.Label(self.card, text="", bg=CARD, fg=MUTED, font=self.f_mono,
                                 anchor="w", justify="left", wraplength=430)
        self.tz_label.pack(fill="x", padx=12, pady=(2, 0))

        self.pills = tk.Frame(self.card, bg=CARD)
        self.pills.pack(fill="x", padx=10, pady=(8, 0))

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
        for w in (self.card, self.ip_label, self.sub_label, self.geo_label,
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

    # -------------------------------------------------- 窗口行为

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

    def quit(self):
        self.stop_global_hotkey()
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

    def handle_launch(self, args, *, activate=False):
        if activate:
            self.activate()
        for flag, open_dialog in (("--help-window", self.open_help), ("--bulk", self.open_bulk),
                                  ("--history", self.open_history)):
            if flag in args:
                open_dialog()
        if args and args[0] and not args[0].startswith("-"):
            self._launch_queries.append(args[0])
            self._run_next_launch_query()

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

    def run_query(self, *, use_clipboard_hint=False):
        if self.busy:
            self.set_status("上一个查询还没结束", ACCENT)
            return
        query = self.entry.get().strip()
        if use_clipboard_hint and not query and self._clipboard_hint:
            query = self._clipboard_hint
            self._query_text.set(query)
        key = self.cfg.get("api_key") or None
        self.busy = True
        self.set_status("查询中…", ACCENT)
        self.dot.configure(fg=ACCENT)

        def work():
            if query and not is_ip(query) and looks_like_host(query):
                data = lookup_dns(query, key)
                return {"kind": "dns", "query": query, "data": data}
            return {"kind": "ip", "query": query, "data": lookup_ip(query, key)}

        def done(result, error):
            if error is not None:
                code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                result = {"kind": "error", "query": query, "error": str(error), "code": code}
            self._render(result)
            self._run_next_launch_query()

        run_background(self.root, self.root, work, done)

    def _render(self, result):
        self.busy = False
        self.dot.configure(fg=GREEN if result["kind"] != "error" else RED)
        self.last_result = result
        for child in self.pills.winfo_children():
            child.destroy()
        self._set_dns_text("")

        if result["kind"] == "error":
            self.ip_label.configure(text="查询失败", fg=RED)
            self.sub_label.configure(text="%s  %s" % (result["query"] or "(本机)", result["error"]))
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
        self._hide_ip_rows(False)
        self.ip_label.configure(text=info.get("ip") or "—", fg=FG)
        head = []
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
        self.geo_label.configure(text=" · ".join(geo) or "位置未知")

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
        pairs = [("VPN", sec.get("vpn")), ("代理", sec.get("proxy")), ("Tor", sec.get("tor")),
                 ("托管", sec.get("hosting"))]
        if sec.get("relay"):
            pairs.append(("中继", True))
        if sec.get("threat"):
            pairs.append(("威胁", True))
        if sec.get("abuser"):
            pairs.append(("滥用", True))
        for name, value in pairs:
            self._pill(name, value)
        risky = sum(1 for _, v in pairs if v)
        self.set_status("匿名/风险标记 %d 项 · %s" % (
            risky, "带 key 完整数据" if info.get("source") == "keyed" else "免 key 精简数据"),
            ACCENT if risky else GREEN)

    def _hide_ip_rows(self, hide):
        specs = [
            (self.geo_label, 12, (7, 0)),
            (self.net_label, 12, (2, 0)),
            (self.tz_label, 12, (2, 0)),
            (self.pills, 10, (8, 0)),
        ]
        for widget, padx, pady in specs:
            if hide:
                widget.pack_forget()
            else:
                widget.pack(fill="x", before=self.dns_box, padx=padx, pady=pady)

    def _render_dns(self, result):
        data = result["data"]
        self._hide_ip_rows(True)
        self.ip_label.configure(text=data.get("query") or result["query"], fg=BLUE)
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
        total = sum(len(v) for v in (data.get("records") or {}).values())
        self.set_status("DNS 记录 %d 条 · %s" % (
            total, "带 key" if self.cfg.get("api_key") else "免 key"), GREEN)

    def _set_dns_text(self, text):
        box = self.dns_box
        box.configure(state="normal")
        box.delete("1.0", "end")
        if text:
            box.insert("1.0", text)
        box.configure(state="disabled")

    def _pill(self, name, value):
        if value is None:
            return
        bg = RED if value else CARD2
        fg = "#ffffff" if value else DIM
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
