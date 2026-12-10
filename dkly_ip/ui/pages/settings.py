"""Embedded settings page."""

import os
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog

from ... import __version__
from ...api import ApiError, lookup_ip
from ...cache import clear_all_caches
from ...autostart import (
    SUPPORTED as AUTOSTART_SUPPORTED,
    is_autostart_enabled,
    is_autostart_minimized,
    set_autostart,
)
from ...config import (
    KEY_DECRYPT_FAILED,
    alert_on_risk_enabled,
    auto_check_self_enabled,
    auto_check_update_enabled,
    auto_shrink_orb_enabled,
    autostart_minimized_enabled,
    close_to_tray_enabled,
    global_hotkey_enabled,
    monitor_interval_seconds,
    theme_name,
    web_guard_enabled,
)
from ...formatting import clip
from ...updater import (
    RELEASES_PAGE,
    UpdateCancelled,
    UpdateDestinationError,
    UpdateError,
    check_for_update,
    discard_update_file,
    download_release_asset,
    launch_windows_update,
    running_executable,
    stage_release_asset,
)
from ...web_guard import whitelist_domains
from ...win_browser_monitor import SUPPORTED as BROWSER_SUPPORTED
from ...win_hotkey import SUPPORTED as HOTKEY_SUPPORTED
from ...win_tray import SUPPORTED as TRAY_SUPPORTED
from ..theme import THEMES
from ..widgets import button, make_scrollable, run_background
from .base import Page, adaptive_wrap, section_card


class SettingsTab(Page):
    """内嵌设置 + 版本更新视图（彻底消灭更新弹窗套娃）。"""

    def __init__(self, app, parent):
        super().__init__(app, parent)
        self.upd_state = {"info": app._latest_update, "checking": False, "download": None}
        self._stage_lock = threading.Lock()
        self._build()

    def on_destroy(self):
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

        status_card = section_card(body, p)
        self.live_summary = tk.Label(status_card, text="", bg=p["card"], fg=p["muted"],
                                     font=app.f_tiny, anchor="w", justify="left")
        adaptive_wrap(self.live_summary).pack(fill="x")

        # --- 卡片 1：版本与内嵌更新（右侧按钮先 pack）---
        sec_upd = section_card(body, p, "版本与自动更新")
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
                                  justify="left", anchor="w")
        adaptive_wrap(self.upd_notes).pack(fill="x", pady=(0, 6))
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
        sec_ui = section_card(body, p, "外观与常规交互")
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
        sec_guard = section_card(body, p, "出口监控与全浏览器网页护盾")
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
        sec_api = section_card(body, p, "数据源（免 Key 即可用）与缓存")
        api_hint = tk.Label(
            sec_api,
            text="免 Key 已支持多源评分、官方 Tor 库与 100 IP 极速扫描；填入免费 dklyIPdatabase Key 可补充威胁/滥用细分标签。",
            bg=p["card"], fg=p["dim"], font=app.f_tiny, justify="left", anchor="w",
        )
        adaptive_wrap(api_hint).pack(fill="x")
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
        clear_all_caches()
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
                clear_all_caches()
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
