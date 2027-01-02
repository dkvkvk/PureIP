"""PureIP main window, tab navigation and window state."""

import threading
import tkinter as tk
from collections import deque
from queue import Empty, Queue
from tkinter import messagebox

from .. import __version__
from ..config import (
    auto_check_self_enabled,
    auto_check_update_enabled,
    auto_shrink_orb_enabled,
    close_to_tray_enabled,
    load_config,
    load_history,
    onboarding_done,
    save_config,
    save_history,
    theme_name,
    web_guard_enabled,
)
from ..status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN, format_bar_summary
from ..win_browser_monitor import BrowserMonitor, SUPPORTED as BROWSER_SUPPORTED
from ..win_hotkey import GlobalHotkey
from ..win_tray import SystemTray
from .dialogs import Dialogs
from .geometry import restored_geometry, screen_bounds
from .tabs import ClaudeTab, DiagnosticsTab, GuardTab, HistoryTab, ScannerTab, SettingsTab
from .theme import font_factory, get_theme, next_theme
from .widgets import CircleIcon, StatusDot, apply_window_shape, context_menu, set_icon, set_taskbar_entry
from .desktop_services import DesktopServices
from .home_view import HomeView


ORB_SIZE = 58
ORB_TRANSPARENT = "#010203"
NAV_ITEMS = (("home", "首页"), ("diag", "体检"), ("scan", "扫描"),
             ("guard", "护盾"), ("history", "历史"), ("settings", "设置"), ("claude", "Claude"))


class App(HomeView, DesktopServices, Dialogs):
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
        self._guide_reposition = None
        self._clipboard_hint = None
        self._launch_queries = deque()
        self._hotkey_pressed = threading.Event()
        self._hotkey = GlobalHotkey(self._hotkey_pressed.set)
        self._hotkey_poll = None
        self._hotkey_deadline = 0
        self._tray = SystemTray()
        self._tray_poll = None
        self._tray_deadline = 0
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
        self._claude_job = None
        self._claude_report = None
        self._claude_last_ip = ""
        self._egress = None
        self._showing_self = False
        self._shape_key = None
        self._shape_job = None
        self._guide_job = None
        self._instance_job = None
        self._closing = False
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
        make_font = font_factory(root)
        self.f_num = make_font("Consolas", 15, "bold")
        self.f_big = make_font("Consolas", 13, "bold")
        self.f_ui = make_font("Microsoft YaHei UI", 9)
        self.f_ui_b = make_font("Microsoft YaHei UI", 9, "bold")
        self.f_ui_s = make_font("Microsoft YaHei UI", 8)
        self.f_mono = make_font("Consolas", 9)
        self.f_tiny = make_font("Consolas", 8)

        self._build()
        self._apply_theme()
        self._start_tray()
        self._bind_shortcuts()
        root.bind("<Map>", self._on_root_map, add="+")
        root.bind("<Destroy>", self._on_root_destroy, add="+")
        root.bind("<FocusIn>", self._on_focus_in)
        root.bind("<FocusOut>", self._on_focus_out)
        root.bind("<Activate>", lambda e: self._cancel_auto_shrink())
        root.bind("<Deactivate>", self._on_focus_out)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.entry.focus_set()
        self._update_global_hotkey()
        self._update_web_guard()
        self._schedule_monitor()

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

    def _build(self):
        p = self.palette

        # 悬浮球容器（收起态显示，使用透明抠图色避免任何方框）
        self.orb_frame = tk.Frame(self.root, bg=ORB_TRANSPARENT, width=ORB_SIZE, height=ORB_SIZE)
        self.orb_icon = CircleIcon(self.orb_frame, prefix="orb", bg=ORB_TRANSPARENT,
                                   level=STATUS_IDLE, cursor="hand2")
        self.orb_icon.place(x=0, y=0, width=ORB_SIZE, height=ORB_SIZE)
        for w in (self.orb_frame, self.orb_icon):
            w.bind("<ButtonPress-1>", self._orb_down)
            w.bind("<B1-Motion>", self._orb_move)
            w.bind("<ButtonRelease-1>", self._orb_up)
            w.bind("<Button-3>", self._orb_menu)

        # 展开态主容器
        wrap = tk.Frame(self.root, bg=p["bg"])
        wrap.place(x=0, y=0, relwidth=1, relheight=1)
        self.wrap = wrap

        # 顶部细状态光带（贴合窗口圆角）
        self.status_strip = tk.Frame(wrap, bg=p["accent"], height=3)
        self.status_strip.pack(fill="x")

        # 标题栏
        bar = tk.Frame(wrap, bg=p["bg"], height=max(34, self.f_tiny.metrics("linespace") + 10))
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
            ("复制", self._copy_active_result),
            ("引导", self.open_guide),
        ):
            lbl = tk.Label(actions, text=text, bg=p["bg"], fg=p["muted"], font=self.f_ui_s,
                           padx=5, cursor="hand2")
            lbl.pack(side="left")
            lbl.bind("<Button-1>", lambda e, fn=cmd: fn())
            lbl.bind("<Enter>", lambda e, w=lbl: w.configure(fg=self.palette["accent"]))
            lbl.bind("<Leave>", lambda e, w=lbl: w.configure(fg=self.palette["muted"]))
            self._foot_links.append(lbl)
        self.ver_foot = tk.Label(actions, text="v" + __version__, bg=p["bg"], fg=p["dim"],
                                 font=self.f_tiny, padx=4)
        self.ver_foot.pack(side="left")

        # 顶部极简下划线导航栏（Linear / Vercel 风格，无厚重方框）
        nav_wrap = tk.Frame(body, bg=p["bg"])
        nav_wrap.pack(fill="x", pady=(0, 10))
        self.nav_wrap = nav_wrap
        self._nav_buttons = {}
        self._nav_lines = {}
        for col, (tid, title) in enumerate(NAV_ITEMS):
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
        self._build_home()
        self.root.bind("<Configure>", self._on_root_configure)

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
        pack = p.get("icon_pack", "")
        self._tray.set_icon_pack(pack)
        set_icon(self.root, pack=pack)
        for dialog in self._dialogs.values():
            set_icon(dialog, pack=pack)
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
        self._apply_home_theme()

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
            "claude": ClaudeTab,
        }
        cls = builders.get(tab_id)
        if cls is None:
            return None
        tab = cls(self, self.page_host)
        self._tabs[tab_id] = tab
        return tab

    def _rebuild_tabs_for_theme(self):
        current = self._active_tab
        for tab in self._tabs.values():
            tab.frame.destroy()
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
        old = self._tabs.get(self._active_tab)
        if tab_id == self._active_tab:
            if old is not None:
                old.on_show()
            return
        if old is not None:
            old.on_hide()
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

    def _bind_shortcuts(self):
        for index, (tab_id, _) in enumerate(NAV_ITEMS, 1):
            self.root.bind("<Control-Key-%d>" % index, lambda event, page=tab_id: self._shortcut_tab(page))
        self.root.bind("<Control-f>", self._shortcut_find)
        self.root.bind("<F5>", self._shortcut_refresh)
        self.root.bind("<Control-r>", self._shortcut_refresh)
        self.root.bind("<Escape>", self._shortcut_escape)

    def _shortcut_tab(self, tab_id):
        self.switch_tab(tab_id)
        return "break"

    def _shortcut_find(self, _event=None):
        if self._active_tab == "home":
            self.collapse(False)
            self.entry.focus_set()
        elif self._active_tab == "history":
            self.collapse(False)
            self._tabs["history"].search_entry.focus_set()
        else:
            return None
        return "break"

    def _shortcut_refresh(self, _event=None):
        if self._active_tab == "home":
            self.check_self_ip()
        elif self._active_tab in ("diag", "claude"):
            self._tabs[self._active_tab].run()
        elif self._active_tab == "guard":
            self._tabs["guard"].refresh()
        else:
            return None
        return "break"

    def _shortcut_escape(self, _event=None):
        guide = self._dialogs.get("PureIP 新手引导")
        if guide is not None:
            guide.event_generate("<Escape>")
        else:
            self.collapse(True)
        return "break"

    def open_diagnostics(self):
        self.switch_tab("diag")

    def open_claude(self):
        self.switch_tab("claude")

    @property
    def _claude_running(self):
        return self._claude_job is not None

    def _copy_active_result(self):
        if self._active_tab == "claude":
            self._tabs["claude"].copy_report()
        else:
            self.copy_result()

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

    def _on_root_configure(self, event):
        if event.widget is self.root:
            self._schedule_shape(event.width, event.height)
            if self._guide_reposition is not None:
                self._guide_reposition()

    def _on_root_map(self, event):
        if event.widget is self.root:
            set_taskbar_entry(self.root, visible=not self.collapsed)
            self._schedule_shape(self.root.winfo_width(), self.root.winfo_height())

    def _schedule_shape(self, width, height):
        key = (self.collapsed, width, height)
        if not self._closing and self._shape_job is None and key != self._shape_key:
            self._shape_job = self.root.after_idle(self._sync_window_shape)

    def _sync_window_shape(self):
        self._shape_job = None
        if self.root.winfo_ismapped():
            self._set_window_shape(self.root.winfo_width(), self.root.winfo_height())

    def _set_window_shape(self, w, h):
        if w < 10 or h < 10:
            return
        # Open Orbit 透明背景图标靠 transparentcolor 呈现，悬浮球模式无需硬裁切
        shape = "none" if self.collapsed else "round"
        key = (self.collapsed, w, h)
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
        menu = context_menu(self.root, p)
        menu.add_command(label="展开面板", command=lambda: self.collapse(False))
        menu.add_command(label="立即检测本机 IP", command=self.check_self_ip)
        menu.add_command(label="环境体检 & AI 测速",
                         command=lambda: (self.collapse(False), self.open_diagnostics()))
        menu.add_command(label="Claude 安全访问", command=self.open_claude)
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
            self.wrap.place_forget()
            self.root.configure(bg=ORB_TRANSPARENT)
            self.orb_frame.place(x=0, y=0, width=ORB_SIZE, height=ORB_SIZE)
            self.root.minsize(ORB_SIZE, ORB_SIZE)
            w, h, x, y = ORB_SIZE, ORB_SIZE, ox, oy
        else:
            w = max(380, self._expanded_width)
            h = max(200, self._expanded_height)
            ex = max(left, min(self.root.winfo_x() + ORB_SIZE - w, right - w))
            ey = max(top, min(self.root.winfo_y(), bottom - h))
            self.orb_frame.place_forget()
            self.root.configure(bg=self.palette["bg"])
            self.wrap.place(x=0, y=0, relwidth=1, relheight=1)
            self.root.minsize(380, ORB_SIZE)
            x, y = ex, ey
        self.root.geometry("%dx%d+%d+%d" % (w, h, x, y))
        self._refresh_bar_title()
        set_taskbar_entry(self.root, visible=not self.collapsed,
                          transparent_color=ORB_TRANSPARENT if self.collapsed else "",
                          before_show=lambda: self._finish_window_layout(w, h))
        if not self.collapsed:
            self.entry.focus_set()

    def _finish_window_layout(self, width, height):
        if self._shape_job is not None:
            self.root.after_cancel(self._shape_job)
            self._shape_job = None
        if not self.collapsed:
            # Tk delivers the parent's new geometry after its idle layout pass.
            self.wrap.place_configure(width=width, height=height, relwidth=0, relheight=0)
        self.root.update_idletasks()
        self._set_window_shape(width, height)
        if not self.collapsed:
            self.wrap.place_configure(width="", height="", relwidth=1, relheight=1)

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
        if self._closing or self.collapsed or not auto_shrink_orb_enabled(self.cfg):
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
        if self._closing:
            return
        self._stop_application_jobs()
        if not self._save_geometry():
            messagebox.showerror("配置保存失败", "本次窗口设置未能保存。", parent=self.root)
        self.root.destroy()

    def _on_root_destroy(self, event):
        if event.widget is self.root:
            self._stop_application_jobs()

    def _stop_application_jobs(self):
        if self._closing:
            return
        self._closing = True
        if self._claude_job is not None:
            self._claude_job.cancel.set()
        self._cancel_auto_shrink()
        self.stop_monitor()
        for attr in ("_update_job", "_shape_job", "_guide_job", "_instance_job"):
            job = getattr(self, attr)
            if job is not None:
                self.root.after_cancel(job)
                setattr(self, attr, None)
        self.stop_global_hotkey()
        self._web_monitor.close()
        if self._web_poll is not None:
            self.root.after_cancel(self._web_poll)
            self._web_poll = None
        self.stop_tray()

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
                                  ("--diag", self.open_diagnostics), ("--claude", self.open_claude)):
            if flag in args:
                open_dialog()
        positional = [a for a in args if a and not a.startswith("-")]
        if positional:
            self._launch_queries.append(positional[0])
            self._run_next_launch_query()
        elif initial and "--claude" not in args and auto_check_self_enabled(self.cfg):
            self.check_self_ip()
        if initial and not args and not onboarding_done(self.cfg):
            self._guide_job = self.root.after(450, self._show_startup_guide)
        if initial and auto_check_update_enabled(self.cfg):
            self._update_job = self.root.after(4000, self._check_update_silently)

    def _show_startup_guide(self):
        self._guide_job = None
        self.open_guide()

    def listen_for_launches(self, requests, initial_args):
        self._instance_job = self.root.after(200, self._poll_launches, requests, initial_args)

    def _poll_launches(self, requests, initial_args=None):
        self._instance_job = None
        if initial_args is not None:
            minimized = "--minimized" in initial_args or "--tray" in initial_args
            if minimized and self._tray_poll is not None and not self._tray.ready:
                self._instance_job = self.root.after(50, self._poll_launches, requests, initial_args)
                return
            self.handle_launch(initial_args, initial=True)
        try:
            args = requests.get_nowait()
        except Empty:
            pass
        else:
            self.handle_launch(args, activate=True)
        self._instance_job = self.root.after(50, self._poll_launches, requests)

    def _run_next_launch_query(self):
        if not self.busy and self._launch_queries:
            self.query_value(self._launch_queries.popleft())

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

    def set_status(self, text, color=None):
        self.status.configure(text=text, fg=color or self.palette["muted"])

    def _clipboard(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("已复制到剪贴板", self.palette["green_fg"])
