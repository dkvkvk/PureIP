"""Embedded guard page."""

import tkinter as tk
from datetime import datetime

from ...config import web_guard_enabled
from ...web_guard import whitelist_domains
from ...win_browser_monitor import SUPPORTED as BROWSER_SUPPORTED
from ..widgets import button
from .base import Page, adaptive_wrap, section_card


class GuardTab(Page):
    """内嵌全浏览器网页安全护盾视图（含白名单增删管理）。"""

    def __init__(self, app, parent):
        super().__init__(app, parent)
        self.recent = []
        self._build()

    def _build(self):
        app = self.app
        p = app.palette

        # 状态头部卡片（右侧按钮先 pack）
        top_card = section_card(self.frame, p)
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
        hint = tk.Label(top_card, text="护盾监测前台浏览器。高危网页会触发提醒，也可以在首页粘贴网址手动检测。",
                        bg=p["card"], fg=p["dim"], font=app.f_tiny, justify="left", anchor="w")
        adaptive_wrap(hint).pack(fill="x", pady=(4, 0))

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
            self.rows.insert("end", "暂无记录。打开网页或在首页粘贴网址开始检测。")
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
