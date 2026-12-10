import threading
import time
import tkinter as tk
import urllib.parse
from collections import deque
from queue import Empty, Queue
from tkinter import messagebox

from .. import __version__
from ..api import ApiError, HOST, lookup_dns
from ..config import (KEY_DECRYPT_FAILED, add_history, alert_on_risk_enabled,
                      auto_check_self_enabled, auto_check_update_enabled, auto_shrink_orb_enabled,
                      close_to_tray_enabled, global_hotkey_enabled, ignored_update_version,
                      load_config, load_history, monitor_interval_seconds,
                      onboarding_done, save_config, save_history, theme_name, web_guard_enabled)
from ..updater import check_for_update
from ..env_check import check_environment
from ..formatting import clip, copy_text, dns_lines, format_tz_offset, summarize, web_guard_lines
from ..reputation import build_reputation, lookup_assessment_ip, lookup_reputation
from ..status import (STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK,
                      STATUS_WARN, assess_ip, detect_egress_change, format_bar_summary,
                      format_tray_tooltip)
from ..validate import clipboard_candidate, is_ip, looks_like_host
from ..web_guard import analyze_url, is_whitelisted, whitelist_domains
from ..win_browser_monitor import BrowserMonitor, SUPPORTED as BROWSER_SUPPORTED
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED, GlobalHotkey
from ..win_tray import SUPPORTED as TRAY_SUPPORTED, SystemTray
from .dialogs import Dialogs
from .geometry import restored_geometry, screen_bounds
from .tabs import DiagnosticsTab, GuardTab, HistoryTab, ScannerTab, SettingsTab
from .theme import font_factory, get_theme, next_theme
from .widgets import (CircleIcon, OrbitGauge, StatusDot, apply_window_shape, run_background,
                      set_icon, set_taskbar_entry)


ORB_SIZE = 58
ORB_TRANSPARENT = "#010203"


class App(Dialogs):
    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        self.history = load_history()
        self.theme_id = theme_name(self.cfg)
        self.palette = get_theme(self.theme_id)
        self.busy = False
        self.collapsed = False
        self.topmost = bool(self.cfg.get("topmost", True))
        self._drag = (0, 0)
        self._orb_press = None
        self._orb_dragged = False
        self._dialogs = {}
        self._clipboard_hint = None
        self._launch_queries = deque()
        self._hotkey_pressed = threading.Event()
        self._hotkey = GlobalHotkey(self._hotkey_pressed.set)
        self._hotkey_poll = None
        self._tray = SystemTray()
        self._tray_poll = None
        self._web_events = Queue(maxsize=32)
        self._web_monitor = BrowserMonitor(self._web_events.put_nowait)
        self._web_poll = None
        self._web_recent = deque(maxlen=60)
        self._web_last_alert = None
        self._monitor_job = None
        self._update_job = None
        self._latest_update = None
        self._tabs = {}
        self._active_tab = "home"
        self._egress = None
        self._showing_self = False
        self._shape_key = None
        self._shrink_job = None
        self._menu_open = False

        root.title("PureIP")
        root.overrideredirect(True)
        root.configure(bg=self.palette["bg"])
        root.attributes("-topmost", self.topmost)
        geo, self._expanded_height = restored_geometry(
            self.cfg.get("geometry"),
            (root.winfo_screenwidth(), root.winfo_screenheight()),
            screen_bounds(root),
            default_size=(620, 540),
            min_size=(580, 500),
        )
        self._expanded_width = int(geo.split("x", 1)[0])
        root.geometry(geo)
        root.minsize(580, ORB_SIZE)
        set_icon(root)

        make_font = font_factory(root)
        self.f_num = make_font("Consolas", 15, "bold")
        self.f_big = make_font("Consolas", 13, "bold")
        self.f_ui = make_font("Microsoft YaHei UI", 9)
        self.f_ui_b = make_font("Microsoft YaHei UI", 9, "bold")
        self.f_ui_s = make_font("Microsoft YaHei UI", 8)
        self.f_mono = make_font("Consolas", 9)
        self.f_tiny = make_font("Consolas", 8)

        self._start_tray()
        self._build()
        self._apply_theme()
        root.bind("<Escape>", lambda e: self.collapse(True))
        root.bind("<Map>", self._on_root_map, add="+")
        root.bind("<FocusIn>", self._on_focus_in)
        root.bind("<FocusOut>", self._on_focus_out)
        root.bind("<Activate>", lambda e: self._cancel_auto_shrink())
        root.bind("<Deactivate>", self._on_focus_out)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.entry.focus_set()
        self._update_global_hotkey()
        self._update_web_guard()
        self._schedule_monitor()
        self.root.after_idle(self._sync_window_shape)

    def _level_color(self, level):
        p = self.palette
        return {
            STATUS_CLEAN: p["green_fg"],
            STATUS_WARN: p["warn_fg"],
            STATUS_RISK: p["red"],
            STATUS_BUSY: p["accent"],
            STATUS_IDLE: p["dim"],
        }.get(level, p["dim"])

    def _strip_color(self, level):
        p = self.palette
        return {
            STATUS_CLEAN: p["green"],
            STATUS_WARN: p["warn"],
            STATUS_RISK: p["red"],
            STATUS_BUSY: p["accent"],
            STATUS_IDLE: p["line"],
        }.get(level, p["line"])

    # -------------------------------------------------- 结构

    def _build(self):
        p = self.palette

        # 悬浮球容器（收起态显示，使用透明抠图色避免任何方框）
        self.orb_frame = tk.Frame(self.root, bg=ORB_TRANSPARENT, width=ORB_SIZE, height=ORB_SIZE)
        self.orb_frame.pack_propagate(False)
        self.orb_icon = CircleIcon(self.orb_frame, prefix="orb", bg=ORB_TRANSPARENT,
                                   level=STATUS_IDLE, cursor="hand2")
        self.orb_icon.pack(fill="both", expand=True)
        for w in (self.orb_frame, self.orb_icon):
            w.bind("<ButtonPress-1>", self._orb_down)
            w.bind("<B1-Motion>", self._orb_move)
            w.bind("<ButtonRelease-1>", self._orb_up)
            w.bind("<Button-3>", self._orb_menu)

        # 展开态主容器
        wrap = tk.Frame(self.root, bg=p["bg"])
        wrap.pack(fill="both", expand=True)
        self.wrap = wrap

        # 顶部细状态光带（贴合窗口圆角）
        self.status_strip = tk.Frame(wrap, bg=p["accent"], height=3)
        self.status_strip.pack(fill="x")

        # 标题栏
        bar = tk.Frame(wrap, bg=p["bg"], height=34)
        bar.pack(fill="x", padx=10, pady=(4, 0))
        bar.pack_propagate(False)
        self.bar = bar
        bar.bind("<Button-1>", self._drag_start)
        bar.bind("<B1-Motion>", self._drag_move)

        self.bar_badge = StatusDot(bar, bg=p["bg"], font=self.f_tiny,
                                   level=STATUS_IDLE, palette=p)
        self.bar_badge.pack(side="left", padx=(4, 6))
        self.title_label = tk.Label(bar, text="PUREIP", bg=p["bg"], fg=p["muted"],
                                    font=self.f_tiny, anchor="w")
        self.title_label.pack(side="left", fill="x", expand=True)
        for widget in (self.bar_badge, self.title_label):
            widget.bind("<Button-1>", self._drag_start)
            widget.bind("<B1-Motion>", self._drag_move)
            widget.bind("<Double-Button-1>", lambda e: self.toggle_topmost())

        self._bar_buttons = []
        self.btn_close = self._bar_button(bar, "✕", self.on_close_button, "red")
        self.btn_min = self._bar_button(bar, "●", lambda: self.collapse(True), "accent")
        self.btn_tray = None
        if self._tray.active:
            self.btn_tray = self._bar_button(bar, "↓", self.hide_to_tray, "muted")
        self.btn_pin = self._bar_button(bar, "📌" if self.topmost else "📍", self.toggle_topmost,
                                        "accent" if self.topmost else "dim")
        self.btn_theme = self._bar_button(bar, "◐", self.cycle_theme, "muted")
        self.btn_update = tk.Label(bar, text="", bg=p["bg"], fg=p["accent"],
                                   font=self.f_tiny, padx=6, cursor="hand2")
        self.btn_update.bind("<Button-1>", lambda e: self.open_update_dialog(self._latest_update))

        # 主体容器
        body = tk.Frame(wrap, bg=p["bg"])
        body.pack(fill="both", expand=True, padx=14, pady=(4, 10))
        self.body = body

        # 底部状态栏先用 side="bottom" 固定占位，绝不被截断
        foot = tk.Frame(body, bg=p["bg"])
        foot.pack(side="bottom", fill="x", pady=(6, 0))
        self.foot = foot
        actions = tk.Frame(foot, bg=p["bg"])
        actions.pack(side="right", padx=(6, 0))
        self.actions_frame = actions
        self.status = tk.Label(foot, text="就绪", bg=p["bg"], fg=p["dim"],
                               font=self.f_ui_s, anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        self._foot_links = []
        for text, cmd in (
            ("复制", self.copy_result),
            ("引导", self.open_guide),
        ):
            lbl = tk.Label(actions, text=text, bg=p["bg"], fg=p["muted"], font=self.f_ui_s,
                           padx=5, cursor="hand2")
            lbl.pack(side="left")
            lbl.bind("<Button-1>", lambda e, fn=cmd: fn())
            lbl.bind("<Enter>", lambda e, w=lbl: w.configure(fg=self.palette["accent"]))
            lbl.bind("<Leave>", lambda e, w=lbl: w.configure(fg=self.palette["muted"]))
            self._foot_links.append(lbl)
            if text == "复制":
                self.copy = lbl
        self.ver_foot = tk.Label(actions, text="v" + __version__, bg=p["bg"], fg=p["dim"],
                                 font=self.f_tiny, padx=4)
        self.ver_foot.pack(side="left")

        # 顶部极简下划线导航栏（Linear / Vercel 风格，无厚重方框）
        nav_wrap = tk.Frame(body, bg=p["bg"])
        nav_wrap.pack(fill="x", pady=(0, 10))
        self.nav_wrap = nav_wrap
        self._nav_buttons = {}
        self._nav_lines = {}
        nav_items = (
            ("home", "首页"),
            ("diag", "体检"),
            ("scan", "扫描"),
            ("guard", "护盾"),
            ("history", "历史"),
            ("settings", "设置"),
        )
        for col, (tid, title) in enumerate(nav_items):
            nav_wrap.columnconfigure(col, weight=1)
            cell = tk.Frame(nav_wrap, bg=p["bg"])
            cell.grid(row=0, column=col, sticky="ew")
            lbl = tk.Label(cell, text=title, bg=p["bg"], fg=p["muted"],
                           font=self.f_ui_s, pady=6, cursor="hand2")
            lbl.pack(fill="x")
            line = tk.Frame(cell, bg=p["divider"], height=2)
            line.pack(fill="x")
            lbl.bind("<Button-1>", lambda e, k=tid: self.switch_tab(k))
            lbl.bind("<Enter>", lambda e, k=tid, w=lbl: w.configure(fg=self.palette["fg"]) if self._active_tab != k else None)
            lbl.bind("<Leave>", lambda e, k=tid, w=lbl: w.configure(fg=self.palette["muted"]) if self._active_tab != k else None)
            self._nav_buttons[tid] = lbl
            self._nav_lines[tid] = line
        self.btn_diag = self._nav_buttons["diag"]
        self.btn_scan = self._nav_buttons["scan"]
        self.btn_guard = self._nav_buttons["guard"]
        self.btn_settings = self._nav_buttons["settings"]

        # 单窗口页面容器
        self.page_host = tk.Frame(body, bg=p["bg"])
        self.page_host.pack(fill="both", expand=True)
        self.home_page = tk.Frame(self.page_host, bg=p["bg"])
        self.home_page.pack(fill="both", expand=True)

        # 搜索行：统一高度 34px
        row = tk.Frame(self.home_page, bg=p["bg"], height=34)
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
        self.sub_label.pack(fill="x", pady=(3, 0))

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
                                    font=self.f_ui, anchor="w", justify="left", wraplength=390)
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
        self.card.bind("<Configure>", lambda e: self._sync_wrap())
        self.root.bind("<Configure>", self._on_root_configure)
        for w in (self.card, header, head_text, top_line, self.card_badge, self.ip_label,
                  self.verdict_label, self.sub_label, self.info_frame, self.geo_label,
                  self.net_label, self.tz_label, self.dns_box):
            w.bind("<Button-3>", self._context_menu)

    def _info_row(self, parent, key, font):
        p = self.palette
        row = tk.Frame(parent, bg=p["card"])
        klbl = tk.Label(row, text=key, bg=p["card"], fg=p["dim"], font=self.f_ui_s, width=4,
                        anchor="nw")
        klbl.pack(side="left", padx=(0, 8), pady=(1, 0))
        self._info_key_labels.append((row, klbl))
        val = tk.Label(row, text="", bg=p["card"], fg=p["fg"], font=font,
                       anchor="w", justify="left", wraplength=330)
        val.pack(side="left", fill="x", expand=True)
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

    def _bar_button(self, parent, text, command, color_key):
        p = self.palette
        label = tk.Label(parent, text=text, bg=p["bg"], fg=p[color_key], font=self.f_tiny,
                         width=3, anchor="center", cursor="hand2")
        label.pack(side="right", fill="y")
        label.bind("<Button-1>", lambda e: command())
        label.bind("<Enter>", lambda e: label.configure(bg=self.palette["card"]))
        label.bind("<Leave>", lambda e: label.configure(bg=self.palette["bg"]))
        self._bar_buttons.append((label, color_key))
        return label

    # -------------------------------------------------- 配色切换

    def set_theme(self, theme_id):
        if theme_id == self.theme_id:
            return
        self.theme_id = theme_id
        self.palette = get_theme(self.theme_id)
        self._apply_theme()
        if self.last_result is not None:
            self._render(self.last_result)

    def cycle_theme(self):
        self.theme_id = next_theme(self.theme_id)
        self.palette = get_theme(self.theme_id)
        self._apply_theme()
        if self.last_result is not None:
            self._render(self.last_result)
        self._save_config(dict(self.cfg, theme=self.theme_id))
        self.set_status("已切换配色：%s" % self.palette["name"], self.palette["accent"])

    def _apply_theme(self):
        p = self.palette
        self.root.configure(bg=ORB_TRANSPARENT if self.collapsed else p["bg"])
        self.orb_frame.configure(bg=ORB_TRANSPARENT)
        self.orb_icon.configure(bg=ORB_TRANSPARENT)
        self.orb_icon.set_pack(p.get("icon_pack", ""))
        self.wrap.configure(bg=p["bg"])
        self.bar.configure(bg=p["bg"])
        self.bar_badge.set_palette(p, bg=p["bg"])
        self.title_label.configure(bg=p["bg"])
        self._refresh_bar_title()
        for label, color_key in self._bar_buttons:
            key = ("accent" if self.topmost else "dim") if label is self.btn_pin else color_key
            label.configure(bg=p["bg"], fg=p[key])
        self.btn_update.configure(bg=p["bg"], fg=p["accent"])
        self.body.configure(bg=p["bg"])
        self.foot.configure(bg=p["bg"])
        self.status.configure(bg=p["bg"])
        self.actions_frame.configure(bg=p["bg"])
        for lbl in self._foot_links:
            lbl.configure(bg=p["bg"], fg=p["muted"])
        self.ver_foot.configure(bg=p["bg"], fg=p["dim"])
        self.nav_wrap.configure(bg=p["bg"])
        for cell in self.nav_wrap.winfo_children():
            cell.configure(bg=p["bg"])
        self.page_host.configure(bg=p["bg"])
        self.home_page.configure(bg=p["bg"])
        self._refresh_nav_styles()
        self._rebuild_tabs_for_theme()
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

    # -------------------------------------------------- 单窗口多标签切换

    def _refresh_nav_styles(self):
        p = self.palette
        for tid, lbl in self._nav_buttons.items():
            active = tid == self._active_tab
            lbl.configure(
                bg=p["bg"],
                fg=p["fg"] if active else p["muted"],
                font=self.f_ui_b if active else self.f_ui_s,
            )
            self._nav_lines[tid].configure(bg=p["accent"] if active else p["divider"])

    def _get_or_create_tab(self, tab_id):
        if tab_id in self._tabs:
            return self._tabs[tab_id]
        builders = {
            "diag": DiagnosticsTab,
            "scan": ScannerTab,
            "guard": GuardTab,
            "history": HistoryTab,
            "settings": SettingsTab,
        }
        cls = builders.get(tab_id)
        if cls is None:
            return None
        tab = cls(self, self.page_host)
        self._tabs[tab_id] = tab
        return tab

    def _rebuild_tabs_for_theme(self):
        current = self._active_tab
        for tid, tab in list(self._tabs.items()):
            if hasattr(tab, "cancel_active"):
                tab.cancel_active()
            try:
                tab.frame.destroy()
            except tk.TclError:
                pass
        self._tabs.clear()
        if current != "home":
            self.home_page.pack_forget()
            tab = self._get_or_create_tab(current)
            if tab is not None:
                tab.frame.pack(fill="both", expand=True)
                tab.on_show()

    def switch_tab(self, tab_id):
        if tab_id not in self._nav_buttons:
            return
        if self.collapsed:
            self.collapse(False)
        for child in self.page_host.winfo_children():
            child.pack_forget()
        self._active_tab = tab_id
        self._refresh_nav_styles()
        if tab_id == "home":
            self.home_page.pack(fill="both", expand=True)
        else:
            tab = self._get_or_create_tab(tab_id)
            if tab is not None:
                tab.frame.pack(fill="both", expand=True)
                tab.on_show()

    def open_diagnostics(self):
        self.switch_tab("diag")

    def open_bulk(self):
        self.switch_tab("scan")

    def open_web_guard(self):
        self.switch_tab("guard")

    def open_history(self):
        self.switch_tab("history")

    def open_settings(self):
        self.switch_tab("settings")

    def open_update_dialog(self, initial_info=None):
        if initial_info is not None:
            self._latest_update = initial_info
        self.switch_tab("settings")
        tab = self._tabs.get("settings")
        if tab is not None:
            if initial_info is None:
                tab.run_update_check()
            else:
                tab.upd_state["info"] = initial_info
                tab._render_update_area()

    # -------------------------------------------------- 窗口形状、悬浮球与托盘

    def _on_root_configure(self, _event=None):
        self._sync_wrap()
        self._sync_window_shape()

    def _on_root_map(self, event):
        if event.widget is self.root:
            set_taskbar_entry(self.root, visible=not self.collapsed)

    def _sync_window_shape(self):
        w = self.root.winfo_width()
        h = self.root.winfo_height()
        if w < 10 or h < 10:
            return
        # Open Orbit 透明背景图标靠 transparentcolor 呈现，悬浮球模式无需硬裁切
        shape = "none" if self.collapsed else "round"
        key = (shape, w, h)
        if key == self._shape_key:
            return
        self._shape_key = key
        apply_window_shape(self.root, shape, w, h, radius=24)

    def _orb_down(self, event):
        self._orb_press = (event.x_root, event.y_root, self.root.winfo_x(), self.root.winfo_y())
        self._orb_dragged = False

    def _orb_move(self, event):
        if not self._orb_press:
            return
        sx, sy, wx, wy = self._orb_press
        dx, dy = event.x_root - sx, event.y_root - sy
        if abs(dx) > 4 or abs(dy) > 4:
            self._orb_dragged = True
        if self._orb_dragged:
            self.root.geometry("+%d+%d" % (wx + dx, wy + dy))

    def _orb_up(self, _event):
        dragged = self._orb_dragged
        self._orb_press = None
        self._orb_dragged = False
        if not dragged:
            self.collapse(False)

    def _orb_menu(self, event):
        p = self.palette
        menu = tk.Menu(self.root, tearoff=0, bg=p["card"], fg=p["fg"],
                       activebackground=p["accent"], activeforeground=p["accent_fg"])
        menu.add_command(label="展开面板", command=lambda: self.collapse(False))
        menu.add_command(label="立即检测本机 IP", command=self.check_self_ip)
        menu.add_command(label="环境体检 & AI 测速",
                         command=lambda: (self.collapse(False), self.open_diagnostics()))
        if self._egress and self._egress.get("ip"):
            menu.add_command(label="复制本机 IP (%s)" % self._egress["ip"],
                             command=lambda: self._clipboard(self._egress["ip"]))
        menu.add_command(label="切换配色 (%s)" % p["name"], command=self.cycle_theme)
        menu.add_command(label="新手引导", command=lambda: (self.collapse(False), self.open_guide()))
        menu.add_command(label="检查更新", command=lambda: (self.collapse(False), self.open_update_dialog(self._latest_update)))
        menu.add_command(label="网页护盾状态", command=lambda: (self.collapse(False), self.open_web_guard()))
        if BROWSER_SUPPORTED:
            action = "暂停" if web_guard_enabled(self.cfg) else "开启"
            menu.add_command(label="网页护盾：" + action, command=self.toggle_web_guard)
        if self._web_last_alert:
            menu.add_command(label="信任上次预警域名", command=self.trust_web_guard_host)
        menu.add_separator()
        menu.add_command(label="退出", command=self.quit)
        self._menu_open = True
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._menu_open = False
            menu.grab_release()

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
                    self.set_status("尚未获取本机 IP", self.palette["muted"])
            elif action == "guide":
                self.activate()
                self.open_guide()
            elif action == "web_guard":
                self.activate()
                self.open_web_guard()
            elif action == "web_toggle":
                self.toggle_web_guard()
            elif action == "web_trust":
                self.trust_web_guard_host()
            elif action == "check_update":
                self.activate()
                self.open_update_dialog(self._latest_update)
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
        if not self.geo_label.winfo_exists():
            return
        width = max(180, self.root.winfo_width() - 105)
        for label in (self.geo_label, self.net_label, self.tz_label):
            if label.winfo_exists():
                label.configure(wraplength=width)
        if self.error_label.winfo_exists():
            self.error_label.configure(wraplength=max(220, self.root.winfo_width() - 60))

    def _refresh_bar_title(self):
        if self.collapsed and self._egress is not None:
            text = format_bar_summary(self._egress["info"], self._egress["assessment"])
            color = self._level_color(self._egress["level"])
            self.title_label.configure(text=text, fg=color)
        else:
            self.title_label.configure(text="PUREIP", fg=self.palette["muted"])

    def toggle_topmost(self):
        self.topmost = not self.topmost
        self.root.attributes("-topmost", self.topmost)
        for win in self._dialogs.values():
            win.attributes("-topmost", self.topmost)
        self.btn_pin.configure(text="📌" if self.topmost else "📍",
                               fg=self.palette["accent"] if self.topmost else self.palette["dim"])
        self._save_geometry()

    def collapse(self, state=None):
        """收起为 58x58 圆形悬浮球，或从悬浮球平滑展开为圆角卡片。"""
        state = not self.collapsed if state is None else state
        if state == self.collapsed:
            return
        self.root.update_idletasks()
        left, top, right, bottom = screen_bounds(self.root)
        self.collapsed = state
        self._shape_key = None
        if self.collapsed:
            w = max(380, self.root.winfo_width())
            h = max(200, self.root.winfo_height())
            self._expanded_width = w
            self._expanded_height = h
            ox = max(left, min(self.root.winfo_x() + w - ORB_SIZE, right - ORB_SIZE))
            oy = max(top, min(self.root.winfo_y(), bottom - ORB_SIZE))
            self.wrap.pack_forget()
            self.root.configure(bg=ORB_TRANSPARENT)
            self.orb_frame.pack(fill="both", expand=True)
            self.root.minsize(ORB_SIZE, ORB_SIZE)
            self.root.geometry("%dx%d+%d+%d" % (ORB_SIZE, ORB_SIZE, ox, oy))
        else:
            w = max(380, self._expanded_width)
            h = max(200, self._expanded_height)
            ex = max(left, min(self.root.winfo_x() + ORB_SIZE - w, right - w))
            ey = max(top, min(self.root.winfo_y(), bottom - h))
            self.orb_frame.pack_forget()
            self.root.configure(bg=self.palette["bg"])
            self.wrap.pack(fill="both", expand=True)
            self.root.minsize(380, ORB_SIZE)
            self.root.geometry("%dx%d+%d+%d" % (w, h, ex, ey))
        set_taskbar_entry(self.root, visible=not self.collapsed,
                          transparent_color=ORB_TRANSPARENT if self.collapsed else "")
        if not self.collapsed:
            self.entry.focus_set()
        self._refresh_bar_title()
        self.root.after_idle(self._sync_window_shape)

    def _cancel_auto_shrink(self):
        if self._shrink_job is not None:
            self.root.after_cancel(self._shrink_job)
            self._shrink_job = None

    def _on_focus_in(self, event=None):
        self._cancel_auto_shrink()
        self._show_clipboard_hint(event)

    def _on_focus_out(self, event=None):
        if event is not None and event.widget is not self.root:
            return
        if self.collapsed or not auto_shrink_orb_enabled(self.cfg):
            return
        self._cancel_auto_shrink()
        self._shrink_job = self.root.after(350, self._maybe_auto_shrink)

    def _maybe_auto_shrink(self):
        self._shrink_job = None
        if self.collapsed or not auto_shrink_orb_enabled(self.cfg):
            return
        if self._menu_open or self._dialogs:
            return
        try:
            focused = self.root.focus_displayof()
        except tk.TclError:
            focused = None
        if focused is not None:
            return
        self.collapse(True)

    def quit(self):
        self._cancel_auto_shrink()
        self.stop_monitor()
        scan_tab = self._tabs.get("scan")
        if scan_tab is not None:
            scan_tab.cancel_active()
        if self._update_job is not None:
            self.root.after_cancel(self._update_job)
            self._update_job = None
        self.stop_global_hotkey()
        self._web_monitor.close()
        if self._web_poll is not None:
            self.root.after_cancel(self._web_poll)
            self._web_poll = None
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
        minimized = initial and ("--minimized" in args or "--tray" in args)
        if minimized:
            if self._tray.active:
                self.root.withdraw()
            else:
                self.root.deiconify()
        elif activate:
            self.activate()
        for flag, open_dialog in (("--help-window", self.open_help), ("--bulk", self.open_bulk),
                                  ("--history", self.open_history), ("--guide", self.open_guide),
                                  ("--diag", self.open_diagnostics)):
            if flag in args:
                open_dialog()
        positional = [a for a in args if a and not a.startswith("-")]
        if positional:
            self._launch_queries.append(positional[0])
            self._run_next_launch_query()
        elif initial and auto_check_self_enabled(self.cfg):
            self.check_self_ip()
        if initial and not args and not onboarding_done(self.cfg):
            self.root.after(450, self.open_guide)
        if initial and auto_check_update_enabled(self.cfg):
            self._update_job = self.root.after(4000, self._check_update_silently)

    def _check_update_silently(self):
        self._update_job = None

        def done(info, error):
            if error is not None or not info or not info.get("has_update"):
                return
            if info["latest"] == ignored_update_version(self.cfg):
                return
            self._latest_update = info
            self._show_update_badge(info)
            self._tray.notify(
                "PureIP 发现新版本 v%s" % info["latest"],
                "当前版本 v%s，点击标题栏更新提示或托盘「检查更新」获取新版。" % info["current"],
                level=STATUS_CLEAN,
            )

        run_background(self.root, self.root, check_for_update, done)

    def _show_update_badge(self, info):
        if info and info.get("has_update") and info["latest"] != ignored_update_version(self.cfg):
            self.btn_update.configure(text="↑ v%s" % info["latest"])
            if not self.btn_update.winfo_ismapped():
                self.btn_update.pack(side="right", fill="y", padx=(0, 2))
        else:
            self.btn_update.configure(text="")
            self.btn_update.pack_forget()

    def _run_next_launch_query(self):
        if not self.busy and self._launch_queries:
            self.query_value(self._launch_queries.popleft())

    def _update_global_hotkey(self):
        if not HOTKEY_SUPPORTED:
            return
        if not global_hotkey_enabled(self.cfg):
            self.stop_global_hotkey()
        elif not self._hotkey.start():
            message = "全局快捷键 Ctrl+Alt+I 已被占用"
            if self.cfg.get(KEY_DECRYPT_FAILED):
                message = self.status.cget("text") + "\n" + message
            self.set_status(message, self.palette["warn_fg"])
        elif self._hotkey_poll is None:
            self._hotkey_poll = self.root.after(50, self._poll_global_hotkey)

    def _poll_global_hotkey(self):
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
                self.orb_icon.set_level(STATUS_RISK)
                self._tray.update(STATUS_RISK, "PureIP\n本机出口检测失败")
                return
            info = self._reuse_egress_info(info)
            if self.last_result is None or self._showing_self:
                self._render({"kind": "ip", "query": "", "data": info, "self_check": True})
            else:
                self._apply_egress(info, self._ip_assessment(info, True))
            self._enrich_ip(info)

        run_background(self.root, self.root, lambda: lookup_assessment_ip("", key), done)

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
        self.orb_icon.set_level(level)
        set_icon(self.root, level)
        self._tray.update(level, format_tray_tooltip(info, assessment))
        self._refresh_bar_title()
        if change is not None:
            self.set_status(change["message"], self._level_color(level))
            if change["became_risk"] and alert_on_risk_enabled(self.cfg):
                self._tray.notify("出口 IP 存在风险",
                                  "%s\n%s" % (change["message"], assessment["headline"]),
                                  level=STATUS_RISK)
        return change

    def _save_geometry(self):
        self.root.update_idletasks()
        if self.collapsed:
            width = self._expanded_width
            height = self._expanded_height
            x = self.root.winfo_x() + ORB_SIZE - width
            y = self.root.winfo_y()
        else:
            width = self.root.winfo_width()
            height = self.root.winfo_height()
            x = self.root.winfo_x()
            y = self.root.winfo_y()
        geometry = "%dx%d+%d+%d" % (width, height, x, y)
        return self._save_config(dict(self.cfg, geometry=geometry, topmost=self.topmost,
                                      theme=self.theme_id))

    def _save_config(self, cfg):
        try:
            save_config(cfg)
        except OSError:
            self.set_status("配置保存失败", self.palette["red"])
            return False
        self.cfg = cfg
        return True

    def _save_history(self, items):
        try:
            save_history(items)
        except OSError:
            self.set_status("历史保存失败", self.palette["red"])
            return False
        self.history = items
        return True

    # -------------------------------------------------- 查询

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

    def _update_web_guard(self):
        enabled = BROWSER_SUPPORTED and web_guard_enabled(self.cfg)
        self._web_monitor.configure(enabled, self.cfg.get("web_guard_whitelist", ()))
        self._tray.set_web_guard_state(enabled, bool(self._web_last_alert))
        if enabled and self._web_poll is None:
            self._web_poll = self.root.after(200, self._poll_web_guard)
        if not enabled and self._web_poll is not None:
            self.root.after_cancel(self._web_poll)
            self._web_poll = None
        if not enabled:
            while True:
                try:
                    self._web_events.get_nowait()
                except Empty:
                    break

    def _poll_web_guard(self):
        self._web_poll = self.root.after(200, self._poll_web_guard)
        while True:
            try:
                row = self._web_events.get_nowait()
            except Empty:
                break
            if is_whitelisted(row["host"], self.cfg.get("web_guard_whitelist", ())):
                continue
            self._web_recent.appendleft(row)
            if row["alert"]:
                self._web_last_alert = row["host"]
                self._tray.set_web_guard_state(True, True)
                message = "%s · %s · %d分" % (row["label"], row["host"], row["score"])
                self._tray.notify("PureIP 网页护盾", message, level=row["level"])
                self.set_status("网页护盾 · " + message, self._level_color(row["level"]))

    def toggle_web_guard(self):
        if not BROWSER_SUPPORTED:
            return
        enabled = not web_guard_enabled(self.cfg)
        if self._save_config(dict(self.cfg, web_guard_enabled=enabled)):
            self._update_web_guard()
            self.set_status("网页护盾 · " + ("已开启" if enabled else "已暂停"))

    def trust_web_guard_host(self, host=None):
        host = host or self._web_last_alert
        trusted = whitelist_domains([host])
        if not trusted:
            return False
        domains = whitelist_domains(self.cfg.get("web_guard_whitelist", ())) | trusted
        if not self._save_config(dict(self.cfg, web_guard_whitelist=sorted(domains))):
            return False
        if is_whitelisted(self._web_last_alert, domains):
            self._web_last_alert = None
        self._update_web_guard()
        self.set_status("网页护盾 · 已信任 " + host)
        return True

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

    def set_status(self, text, color=None):
        self.status.configure(text=text, fg=color or self.palette["muted"])

    def copy_result(self):
        if self.last_result:
            self._clipboard(copy_text(self.last_result))

    def _clipboard(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("已复制到剪贴板", self.palette["green_fg"])

    def _context_menu(self, event):
        """结果区右键菜单。"""
        p = self.palette
        result = self.last_result
        menu = tk.Menu(self.root, tearoff=0, bg=p["card"], fg=p["fg"],
                       activebackground=p["accent"], activeforeground=p["accent_fg"])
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

    # -------------------------------------------------- 设置

    def _update_mode_hint(self):
        p = self.palette
        if self.cfg.get(KEY_DECRYPT_FAILED):
            self.set_status("已保存的 API key 无法解密，请重新填写", p["red"])
        elif self.cfg.get("api_key"):
            self.set_status("就绪 · 已配置 API key", p["green_fg"])
        else:
            self.set_status("就绪 · 免 Key 模式", p["dim"])
