"""Embedded history page."""

import tkinter as tk

from ...config import filter_history
from ..widgets import button
from .base import Page


class HistoryTab(Page):
    """内嵌查询历史视图。"""

    def __init__(self, app, parent):
        super().__init__(app, parent)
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
        self.search_entry = tk.Entry(holder, textvariable=self.keyword, bg=p["card"], fg=p["fg"],
                         insertbackground=p["accent"], relief="flat", bd=0, font=app.f_ui_s)
        self.search_entry.pack(fill="x", padx=8, pady=4)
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
        self._search_trace = self.keyword.trace_add("write", self._search_changed)

    def on_destroy(self):
        self.keyword.trace_remove("write", self._search_trace)

    def _search_changed(self, *_):
        self.refresh()

    def on_show(self):
        self.refresh()

    def refresh(self):
        self.lb.delete(0, "end")
        self.visible = filter_history(self.app.history, self.keyword.get())
        if not self.visible:
            self.lb.insert("end", "没有匹配的查询记录。试试其他关键词。"
                           if self.app.history else "还没有查询记录。可在首页查询 IP 或域名。")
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
