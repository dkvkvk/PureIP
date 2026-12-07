import tkinter as tk
from datetime import datetime
from tkinter import filedialog

from .. import __version__
from ..api import ApiError, BULK_LIMIT, lookup_bulk, lookup_ip
from ..config import (KEY_DECRYPT_FAILED, add_history, alert_on_risk_enabled,
                      auto_check_self_enabled, auto_shrink_orb_enabled, close_to_tray_enabled,
                      filter_history, global_hotkey_enabled, monitor_interval_seconds)
from ..export import bulk_rows_to_csv
from ..formatting import clip
from ..validate import extract_ips, parse_bulk_input
from ..win_hotkey import SUPPORTED as HOTKEY_SUPPORTED
from ..win_tray import SUPPORTED as TRAY_SUPPORTED
from .geometry import screen_bounds
from .theme import ACCENT, BG, CARD, CARD2, DIM, FG, GREEN, LINE, MUTED, RED
from .widgets import button, card, run_background, set_icon


class Dialogs:
    def _make_dialog(self, title, size, offset):
        existing = self._dialogs.get(title)
        if existing is not None:
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return None

        win = tk.Toplevel(self.root)
        self._dialogs[title] = win
        win.title(title)
        win.configure(bg=BG)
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

    def open_bulk(self):
        win = self._make_dialog("批量查询", (600, 500), (-60, 20))
        if win is None:
            return

        tk.Label(win, text="批量 IP 查询（最多 %d 个）" % BULK_LIMIT, bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(win, text="用换行、空格、逗号或分号分隔。免 key 模式逐个查询，较慢。",
                 bg=BG, fg=DIM, font=self.f_tiny, anchor="w").pack(fill="x", padx=16)

        entry = tk.Text(win, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                        font=self.f_mono, height=4, highlightthickness=1,
                        highlightbackground=LINE)
        entry.pack(fill="x", padx=16, pady=10)
        entry.focus_set()

        extract_mode = tk.BooleanVar(master=win, value=False)
        tk.Checkbutton(win, text="从文本中提取 IP", variable=extract_mode, bg=BG, fg=FG,
                       activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16, pady=(0, 6))

        cols = tk.Frame(win, bg=BG)
        cols.pack(fill="both", expand=True, padx=16)
        cols.columnconfigure(0, weight=1)

        result = tk.Text(cols, bg=CARD, fg=FG, font=self.f_mono, relief="flat", bd=0,
                         highlightthickness=0, wrap="none", height=1)
        scroll = tk.Scrollbar(cols, command=result.yview, bg=CARD2, troughcolor=CARD, width=10)
        result.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        result.configure(yscrollcommand=scroll.set, state="disabled")
        result.tag_configure("err", foreground=RED)
        last_rows, last_invalid = [], []

        def show(lines):
            result.configure(state="normal")
            result.delete("1.0", "end")
            for text, tag in lines:
                result.insert("end", text + "\n", tag)
            result.configure(state="disabled")

        def do_query():
            nonlocal last_rows, last_invalid
            text = entry.get("1.0", "end")
            extracting = extract_mode.get()
            ips, invalid = (extract_ips(text), []) if extracting else parse_bulk_input(text)
            last_rows, last_invalid = [], []
            export_status.configure(text="")
            invalid_rows = [("%-16s  不是合法 IP" % ip, "err") for ip in invalid]
            if not ips:
                last_invalid = invalid
                show(invalid_rows or [("请先输入 IP", "err")])
                return
            if len(ips) > BULK_LIMIT:
                count = "共提取到 %d 个" if extracting else "当前 %d 个"
                message = "一次最多 %d 个 IP（%s）" % (BULK_LIMIT, count % len(ips))
                show([(message, "err")] + invalid_rows)
                return
            key = self.cfg.get("api_key") or None
            go.configure(state="disabled", text="查询中…")
            show([("查询中…", "")] + invalid_rows)

            def done(rows, error):
                nonlocal last_rows, last_invalid
                go.configure(state="normal", text="查询")
                last_invalid = invalid
                if error is not None:
                    message = str(error) if isinstance(error, ApiError) else "查询失败：%s" % error
                    last_rows = [(ip, None, message) for ip in ips]
                    show([(message, "err")] + invalid_rows)
                    self.set_status("批量查询失败", RED)
                    return
                last_rows = rows
                show_bulk(rows, invalid_rows)

            run_background(self.root, win, lambda: lookup_bulk(ips, key), done)

        def show_bulk(rows, invalid_rows):
            lines = []
            history = self.history
            for ip, info, error in rows:
                if error is not None:
                    lines.append(("%-16s  ERROR: %s" % (ip, error), "err"))
                    continue
                place = " / ".join(x for x in (info.get("cc"), info.get("city")) if x) or "?"
                org = clip(info.get("org") or "?", 24)
                asn = "AS%s" % info["asn"] if info.get("asn") else "-"
                sec = info.get("sec") or {}
                flags = [label for label, key in (("VPN", "vpn"), ("代理", "proxy"), ("Tor", "tor"))
                         if sec.get(key)]
                tag = (" [" + ",".join(flags) + "]") if flags else ""
                lines.append(("%-16s  %-14s  %-24s  %-9s%s" % (ip, place, org, asn, tag), ""))
                history = add_history(history, ip, "ip", place)
            show(lines + invalid_rows or [("无结果", "")])
            if history is self.history:
                self.set_status("批量查询失败", RED)
            else:
                self.set_status("批量查询完成 · %d 个 IP" % len(rows), GREEN)
                self._save_history(history)

        def export_csv():
            def status(text, color=MUTED):
                export_status.configure(text=text, fg=color)
                self.set_status(text, color)

            if not last_rows and not last_invalid:
                status("没有可导出的结果", RED)
                return
            try:
                path = filedialog.asksaveasfilename(
                    parent=win, title="导出 CSV", defaultextension=".csv",
                    initialfile=datetime.now().strftime("dkly-bulk-%Y%m%d-%H%M%S.csv"),
                    filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")],
                )
                if not path:
                    status("已取消导出")
                    return
                with open(path, "w", encoding="utf-8-sig", newline="") as output:
                    output.write(bulk_rows_to_csv(last_rows, last_invalid))
            except (OSError, tk.TclError):
                status("CSV 导出失败", RED)
            else:
                status("CSV 导出成功", GREEN)

        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=(6, 14))
        go = button(btnbar, "查询", do_query, bg=ACCENT, fg="#1a1200", font=self.f_ui_b, padx=18)
        go.pack(side="left")
        button(btnbar, "复制结果", lambda: self._clipboard(result.get("1.0", "end").strip()),
               bg=CARD2, fg=MUTED, font=self.f_ui).pack(side="left", padx=(8, 0))
        button(btnbar, "导出 CSV", export_csv, bg=CARD2, fg=MUTED,
               font=self.f_ui).pack(side="left", padx=(8, 0))
        export_status = tk.Label(btnbar, bg=BG, fg=MUTED, font=self.f_tiny)
        export_status.pack(side="right")

    def open_history(self):
        win = self._make_dialog("查询历史", (520, 400), (20, 20))
        if win is None:
            return

        tk.Label(win, text="最近查询（点一条重新查询）", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        search = tk.Frame(win, bg=BG)
        search.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(search, text="搜索历史", bg=BG, fg=MUTED, font=self.f_ui).pack(side="left")
        keyword = tk.StringVar(master=win)
        filter_entry = tk.Entry(search, textvariable=keyword, bg=CARD2, fg=FG,
                                insertbackground=ACCENT, relief="flat", font=self.f_ui,
                                highlightthickness=1, highlightbackground=LINE)
        filter_entry.pack(side="left", fill="x", expand=True, padx=(8, 0), ipady=3)

        frame = card(win)
        canvas = tk.Canvas(frame, bg=CARD, highlightthickness=0, height=1)
        scroll = tk.Scrollbar(frame, command=canvas.yview, bg=CARD2, troughcolor=CARD, width=10)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        canvas.configure(yscrollcommand=scroll.set)
        inner = tk.Frame(canvas, bg=CARD)
        canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        def rerender():
            for c in inner.winfo_children():
                c.destroy()
            items = filter_history(self.history, keyword.get())
            canvas.yview_moveto(0)
            if not items:
                message = "（没有匹配的历史）" if self.history else "（暂无历史，查一个 IP 试试）"
                tk.Label(inner, text=message, bg=CARD, fg=DIM,
                         font=self.f_ui, anchor="w").pack(fill="x", padx=12, pady=12)
                return
            for item in items:
                q = item.get("query")
                summary = clip(item.get("summary") or "", 26)
                at = item.get("at") or ""
                rowf = tk.Frame(inner, bg=CARD)
                rowf.pack(fill="x", padx=8, pady=2)

                def make_cmd(qq):
                    def cmd(e=None):
                        self.collapse(False)
                        self.entry.delete(0, "end")
                        self.entry.insert(0, qq)
                        self.run_query()
                        win.destroy()
                    return cmd

                lbl = tk.Label(rowf, text="%s  ·  %s" % (q, summary), bg=CARD, fg=FG,
                               font=self.f_ui, anchor="w", cursor="hand2")
                lbl.pack(side="left", fill="x", expand=True)
                lbl.bind("<Button-1>", make_cmd(q))
                tk.Label(rowf, text=at[5:], bg=CARD, fg=DIM, font=self.f_tiny).pack(side="right")

        trace = keyword.trace_add("write", lambda *_: rerender())
        filter_entry.bind("<Destroy>", lambda e: keyword.trace_remove("write", trace))
        rerender()
        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=12)

        def clear():
            if self._save_history([]):
                keyword.set("")
                notice.configure(text="")
            else:
                notice.configure(text="历史保存失败")

        notice = tk.Label(btnbar, bg=BG, fg=RED, font=self.f_ui)
        notice.pack(side="left")
        button(btnbar, "清空历史", clear, bg=CARD2, fg=RED, font=self.f_ui).pack(side="right")

    def open_help(self):
        win = self._make_dialog("帮助", (520, 560), (20, 30))
        if win is None:
            return

        tk.Label(win, text="dkly IP Terminal · 帮助", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        frame = card(win)
        text = tk.Text(frame, bg=CARD, fg=FG, font=self.f_ui, relief="flat", bd=0,
                       highlightthickness=0, wrap="word", padx=12, pady=10)
        text.pack(fill="both", expand=True)
        scroll = tk.Scrollbar(frame, command=text.yview, bg=CARD2, troughcolor=CARD,
                              width=10)
        scroll.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll.set)

        help_text = (
            "【出口纯净度与状态图标】\n"
            "· 绿色对勾：出口纯净（无 VPN/代理/Tor/托管/威胁标记）\n"
            "· 黄色感叹号：仅命中机房托管或中继（注意）\n"
            "· 红色感叹号：命中 VPN / 代理 / Tor / 威胁 / 滥用，或检测失败\n"
            "· 点输入框旁「本机」可随时检测当前出口；收起为标题条时直接显示出口摘要\n"
            "· Windows 托盘同步显示红/黄/绿状态图标，右键可快速检测或复制本机 IP\n\n"
            "【怎么查】\n"
            "· 输入 IP（如 8.8.8.8）→ 地理位置卡片 + 纯净度结论\n"
            "· 输入域名（如 github.com）→ DNS 记录：A/AAAA/MX/NS/TXT 等\n"
            "· 留空直接查询 → 查本机公网 IP\n"
            "· 回车或点「查询」执行\n"
            "· 切回窗口时，空输入框可提示剪贴板中的 IP 或域名。按回车查询，可在「设置」关闭提示\n"
            "· 结果区右键：复制 IP / 复制位置 / 浏览器打开\n\n"
            "【批量 / 历史】\n"
            "· 点底部「批量」：一次最多查 10 个 IP，支持换行、空格、逗号和分号。非法输入会标红\n"
            "· 勾选「从文本中提取 IP」可从日志提取 IPv4 和 IPv6，并按出现顺序去重\n"
            "· 支持 IP:1.2.3.4 和 addr:2001:db8::1 等带字段前缀的日志\n"
            "· 点「导出 CSV」保存结果和错误原因，Excel 可直接打开\n"
            "· 免 key 模式会逐个查询，速度较慢\n"
            "· 点底部「历史」：最近 50 条查询，支持按查询内容或摘要搜索，点一条即可重查\n"
            "· 点「清空历史」会同时清空搜索框\n"
            "· 历史存在本机 APPDATA/dkly-ip-terminal/history.json\n\n"
            "【API Key】\n"
            "· 在「设置」填入 dklyIPdatabase 的 key，可先点「测试」确认有效，再保存\n"
            "· 免费注册：ipinfo.dkly.net/dashboard/register.php\n"
            "· 留空即可用免 key 端点。带 key 的请求会发送给 dklyIPdatabase\n"
            "· Windows 使用 DPAPI 在本机加密保存 key，换电脑或账户后可能需要重新填写\n\n"
            "【窗口操作】\n"
            "· 拖标题栏移动；双击标题或点 📌 切换置顶\n"
            "· 点「◐」一键切换 3 套配色（极光暗夜 / 云白极简 / 暮紫微光）\n"
            "· 点「●」或按 Esc 缩成圆形悬浮球；单击球展开，按住球拖动，右键打开快捷菜单\n"
            "· Windows 按 Ctrl+Alt+I 唤出窗口，可在「设置」即时关闭或开启快捷键\n"
            "· 同一配置目录重复启动会唤出已有窗口，直接执行传入的查询或弹窗指令\n"
            "· 「复制」把当前结果拷到剪贴板\n"
            "· 窗口会记住上次位置\n\n"
            "【两种模式】\n"
            "· 免 key：IP 基础字段 + DNS，够日常用\n"
            "· 带 key：完整字段（货币 / EU / 公司类型 / 中继·威胁信号）\n\n"
            "【数据来源】\n"
            "dklyIPdatabase — 免费非商业 IP 地理位置 API\n"
            "ipinfo.dkly.net  ·  版本 " + __version__ + "\n"
        )
        text.insert("1.0", help_text)
        text.configure(state="disabled")

        button(win, "知道了", win.destroy, bg=ACCENT, fg="#1a1200",
               font=self.f_ui_b, padx=20).pack(pady=12)

    def open_settings(self):
        win = self._make_dialog("设置", None, (40, 60))
        if win is None:
            return

        tk.Label(win, text="dklyIPdatabase API Key", bg=BG, fg=FG, font=self.f_ui_b,
                 anchor="w").pack(fill="x", padx=16, pady=(14, 2))
        tk.Label(win, text="留空则使用免 key 端点（仅 IP 基础字段）。\n免费注册：ipinfo.dkly.net/dashboard/register.php",
                 bg=BG, fg=DIM, font=self.f_tiny, justify="left", anchor="w").pack(fill="x", padx=16)

        entry = tk.Entry(win, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                         font=self.f_mono, width=44, highlightthickness=1,
                         highlightbackground=LINE)
        entry.pack(fill="x", padx=16, pady=10, ipady=5)
        entry.insert(0, self.cfg.get("api_key") or "")
        entry.focus_set()

        clipboard_hint = tk.BooleanVar(master=win, value=self.cfg.get("clipboard_hint", True))
        tk.Checkbutton(win, text="读取剪贴板提示", variable=clipboard_hint, bg=BG, fg=FG,
                       activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        global_hotkey = tk.BooleanVar(master=win, value=global_hotkey_enabled(self.cfg))
        tk.Checkbutton(win, text="全局快捷键唤出 (Ctrl+Alt+I)", variable=global_hotkey,
                       bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       state="normal" if HOTKEY_SUPPORTED else "disabled",
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        auto_check_self = tk.BooleanVar(master=win, value=auto_check_self_enabled(self.cfg))
        tk.Checkbutton(win, text="启动时自动检测本机出口 IP", variable=auto_check_self,
                       bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        auto_shrink_orb = tk.BooleanVar(master=win, value=auto_shrink_orb_enabled(self.cfg))
        tk.Checkbutton(win, text="失去焦点时自动缩成悬浮球", variable=auto_shrink_orb,
                       bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        alert_on_risk = tk.BooleanVar(master=win, value=alert_on_risk_enabled(self.cfg))
        tk.Checkbutton(win, text="出口变红时发送提醒", variable=alert_on_risk,
                       bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        close_to_tray = tk.BooleanVar(master=win, value=close_to_tray_enabled(self.cfg))
        tk.Checkbutton(win, text="点关闭按钮 (✕) 隐藏到托盘", variable=close_to_tray,
                       bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                       state="normal" if TRAY_SUPPORTED else "disabled",
                       font=self.f_ui, highlightthickness=0).pack(anchor="w", padx=16)

        interval_row = tk.Frame(win, bg=BG)
        interval_row.pack(fill="x", padx=16, pady=(6, 2))
        tk.Label(interval_row, text="定时巡检：", bg=BG, fg=MUTED, font=self.f_ui).pack(side="left")
        monitor_interval = tk.IntVar(master=win, value=monitor_interval_seconds(self.cfg))
        for label, secs in (("关闭", 0), ("1 分钟", 60), ("5 分钟", 300), ("15 分钟", 900)):
            tk.Radiobutton(
                interval_row, text=label, variable=monitor_interval, value=secs,
                bg=BG, fg=FG, activebackground=BG, activeforeground=FG, selectcolor=CARD2,
                font=self.f_ui, highlightthickness=0,
            ).pack(side="left", padx=(4, 2))

        notice = tk.Label(win, bg=BG, font=self.f_ui, anchor="w")
        notice.pack(fill="x", padx=16, pady=(0, 6))

        def save():
            cfg = dict(
                self.cfg,
                api_key=entry.get().strip(),
                clipboard_hint=clipboard_hint.get(),
                global_hotkey=global_hotkey.get(),
                auto_check_self=auto_check_self.get(),
                auto_shrink_orb=auto_shrink_orb.get(),
                alert_on_risk=alert_on_risk.get(),
                close_to_tray=close_to_tray.get(),
                monitor_interval=monitor_interval.get(),
            )
            cfg.pop(KEY_DECRYPT_FAILED, None)
            if self._save_config(cfg):
                if not cfg["clipboard_hint"]:
                    self._clear_clipboard_hint()
                self._update_mode_hint()
                win.destroy()
                self._update_global_hotkey()
                self._schedule_monitor()
            else:
                notice.configure(text="配置保存失败", fg=RED)

        def test_key():
            key = entry.get().strip()
            if not key:
                notice.configure(text="请先输入 API key", fg=RED)
                return
            test.configure(state="disabled")
            notice.configure(text="正在测试…", fg=ACCENT)

            def done(_result, error):
                test.configure(state="normal")
                if entry.get().strip() != key:
                    notice.configure(text="API key 已更改，请重新测试", fg=MUTED)
                elif error is None:
                    notice.configure(text="key 有效", fg=GREEN)
                else:
                    code = error.code if isinstance(error, ApiError) else "UNKNOWN"
                    notice.configure(text="测试失败 · %s" % code, fg=RED)

            run_background(self.root, win, lambda: lookup_ip("8.8.8.8", key), done)

        buttons = tk.Frame(win, bg=BG)
        buttons.pack(fill="x", padx=16, pady=(0, 14))
        test = button(buttons, "测试", test_key, bg=CARD2, fg=FG, font=self.f_ui)
        test.pack(side="left")
        button(buttons, "保存", save, bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
               padx=16).pack(side="right")
        button(buttons, "取消", win.destroy, bg=CARD2, fg=MUTED,
               font=self.f_ui).pack(side="right", padx=(0, 8))
        entry.bind("<Return>", lambda e: save())
