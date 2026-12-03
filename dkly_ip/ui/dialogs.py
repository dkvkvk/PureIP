import threading
import tkinter as tk

from .. import __version__
from ..api import ApiError, lookup_bulk
from ..config import add_history, save_config, save_history
from ..formatting import clip
from .theme import ACCENT, BG, CARD, CARD2, DIM, FG, GREEN, LINE, MUTED, RED


class Dialogs:
    def open_bulk(self):
        win = tk.Toplevel(self.root)
        win.title("批量查询")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("600x500+%d+%d" % (self.root.winfo_x() - 60, self.root.winfo_y() + 20))
        win.resizable(False, False)

        tk.Label(win, text="批量 IP 查询（最多 10 个）", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(win, text="每行一个 IP，或用空格 / 逗号分隔", bg=BG, fg=DIM,
                 font=self.f_tiny, anchor="w").pack(fill="x", padx=16)

        entry = tk.Text(win, bg=CARD2, fg=FG, insertbackground=ACCENT, relief="flat",
                        font=self.f_mono, height=4, highlightthickness=1,
                        highlightbackground=LINE)
        entry.pack(fill="x", padx=16, pady=10)
        entry.focus_set()

        cols = tk.Frame(win, bg=BG)
        cols.pack(fill="both", expand=True, padx=16)
        cols.columnconfigure(0, weight=1)

        result = tk.Text(cols, bg=CARD, fg=FG, font=self.f_mono, relief="flat", bd=0,
                         highlightthickness=0, wrap="none")
        scroll = tk.Scrollbar(cols, command=result.yview, bg=CARD2, troughcolor=CARD, width=10)
        result.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        result.configure(yscrollcommand=scroll.set, state="disabled")
        result.tag_configure("head", foreground=ACCENT)
        result.tag_configure("err", foreground=RED)

        def show(text, tag=None):
            result.configure(state="normal")
            result.delete("1.0", "end")
            if text:
                result.insert("1.0", text, tag or "")
            result.configure(state="disabled")

        def do_query():
            raw = entry.get("1.0", "end").strip()
            parts = [p for p in __import__("re").split(r"[\s,;]+", raw) if p]
            if not parts:
                show("请先输入 IP", "err")
                return
            if len(parts) > 10:
                show("一次最多 10 个 IP（当前 %d 个）" % len(parts), "err")
                return
            show("查询中…")
            win.update_idletasks()

            def work():
                try:
                    rows = lookup_bulk(parts, self.cfg.get("api_key") or None)
                    self.root.after(0, lambda: show_bulk(rows))
                except ApiError as exc:
                    self.root.after(0, lambda msg=str(exc): show(msg, "err"))
                except Exception as exc:
                    self.root.after(0, lambda msg=str(exc): show("查询失败：%s" % msg, "err"))

            threading.Thread(target=work, daemon=True).start()

        def show_bulk(rows):
            lines = []
            for ip, info, err in rows:
                if err:
                    lines.append("%-16s  ERROR: %s" % (ip, clip(err, 40)))
                else:
                    place = " / ".join(x for x in (info.get("cc"), info.get("city")) if x) or "?"
                    org = clip(info.get("org") or "?", 24)
                    asn = "AS%s" % info["asn"] if info.get("asn") else "-"
                    sec = info.get("sec") or {}
                    flags = []
                    for label, key in (("VPN", "vpn"), ("代理", "proxy"), ("Tor", "tor")):
                        if sec.get(key):
                            flags.append(label)
                    tag = (" [" + ",".join(flags) + "]") if flags else ""
                    lines.append("%-16s  %-14s  %-24s  %-9s%s" % (ip, place, org, asn, tag))
                    # 逐个加入历史
                    self.history = add_history(self.history, ip, "ip", place)
            show("\n".join(lines) or "无结果")
            save_history(self.history)
            self.set_status("批量查询完成 · %d 个 IP" % len(rows), GREEN)

        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=(6, 14))
        go = tk.Label(btnbar, text="查询", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                      padx=18, pady=5, cursor="hand2")
        go.pack(side="left")
        go.bind("<Button-1>", lambda e: do_query())
        cp = tk.Label(btnbar, text="复制结果", bg=CARD2, fg=MUTED, font=self.f_ui,
                      padx=12, pady=5, cursor="hand2")
        cp.pack(side="left", padx=(8, 0))
        cp.bind("<Button-1>", lambda e: self._clipboard(result.get("1.0", "end").strip(), win))
        win.bind("<Escape>", lambda e: win.destroy())

    def open_history(self):
        win = tk.Toplevel(self.root)
        win.title("查询历史")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("520x400+%d+%d" % (self.root.winfo_x() + 20, self.root.winfo_y() + 20))
        win.resizable(False, False)

        tk.Label(win, text="最近查询（点一条重新查询）", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        frame = tk.Frame(win, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        frame.pack(fill="both", expand=True, padx=16)
        canvas = tk.Canvas(frame, bg=CARD, highlightthickness=0)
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
            if not self.history:
                tk.Label(inner, text="（暂无历史，查一个 IP 试试）", bg=CARD, fg=DIM,
                         font=self.f_ui, anchor="w").pack(fill="x", padx=12, pady=12)
                return
            for item in self.history:
                q = item.get("query")
                summary = clip(item.get("summary") or "", 26)
                at = item.get("at") or ""
                rowf = tk.Frame(inner, bg=CARD)
                rowf.pack(fill="x", padx=8, pady=2)

                def make_cmd(qq):
                    def cmd(e=None):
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

        rerender()
        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=16, pady=12)

        def clear():
            self.history = []
            save_history(self.history)
            rerender()

        clr = tk.Label(btnbar, text="清空历史", bg=CARD2, fg=RED, font=self.f_ui,
                       padx=12, pady=5, cursor="hand2")
        clr.pack(side="right")
        clr.bind("<Button-1>", lambda e: clear())
        win.bind("<Escape>", lambda e: win.destroy())

    def open_help(self):
        win = tk.Toplevel(self.root)
        win.title("帮助")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("520x560+%d+%d" % (self.root.winfo_x() + 20, self.root.winfo_y() + 30))
        win.resizable(False, False)

        tk.Label(win, text="dkly IP Terminal · 帮助", bg=BG, fg=ACCENT,
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(14, 8))

        frame = tk.Frame(win, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        frame.pack(fill="both", expand=True, padx=16)
        text = tk.Text(frame, bg=CARD, fg=FG, font=self.f_ui, relief="flat", bd=0,
                       highlightthickness=0, wrap="word", padx=12, pady=10)
        text.pack(fill="both", expand=True)
        scroll = tk.Scrollbar(frame, command=text.yview, bg=CARD2, troughcolor=CARD,
                              width=10)
        scroll.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll.set)

        help_text = (
            "【怎么查】\n"
            "· 输入 IP（如 8.8.8.8）→ 地理位置卡片：国家/城市/ASN/ISP/时区 + VPN·代理·Tor·托管标记\n"
            "· 输入域名（如 github.com）→ DNS 记录：A/AAAA/MX/NS/TXT 等\n"
            "· 留空直接查询 → 查本机公网 IP\n"
            "· 回车或点「查询」执行\n"
            "· 结果区右键：复制 IP / 复制位置 / 浏览器打开\n\n"
            "【批量 / 历史】\n"
            "· 点底部「批量」：一次查最多 10 个 IP（每行一个或空格/逗号分隔），出表格\n"
            "· 点底部「历史」：最近 50 条查询，点一条即可重查，可清空\n"
            "· 历史存在本机 APPDATA/dkly-ip-terminal/history.json\n\n"
            "【API Key】\n"
            "· 点「设置」填入 dklyIPdatabase 的 key，解锁完整字段 + DNS 额度\n"
            "· 免费注册：ipinfo.dkly.net/dashboard/register.php\n"
            "· 不填 key 也能用（免 key 端点），key 只存在本机，不会上传\n\n"
            "【窗口操作】\n"
            "· 拖标题栏移动；双击标题或点 📌 切换置顶\n"
            "· 点「—」或按 Esc 收起为标题条；点「✕」退出\n"
            "· 「复制」把当前结果拷到剪贴板\n"
            "· 查询历史会记住上次位置\n\n"
            "【两种模式】\n"
            "· 免 key：IP 基础字段 + DNS，够日常用\n"
            "· 带 key：完整字段（货币 / EU / 公司类型 / 中继·威胁信号）\n\n"
            "【数据来源】\n"
            "dklyIPdatabase — 免费非商业 IP 地理位置 API\n"
            "ipinfo.dkly.net  ·  版本 " + __version__ + "\n"
        )
        text.insert("1.0", help_text)
        text.configure(state="disabled")

        close = tk.Label(win, text="知道了", bg=ACCENT, fg="#1a1200", font=self.f_ui_b,
                         padx=20, pady=5, cursor="hand2")
        close.pack(pady=12)
        close.bind("<Button-1>", lambda e: win.destroy())
        win.bind("<Escape>", lambda e: win.destroy())

    def open_settings(self):
        win = tk.Toplevel(self.root)
        win.title("设置")
        win.configure(bg=BG)
        win.attributes("-topmost", True)
        win.geometry("+%d+%d" % (self.root.winfo_x() + 40, self.root.winfo_y() + 60))
        win.resizable(False, False)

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

        def save():
            self.cfg["api_key"] = entry.get().strip()
            save_config(self.cfg)
            self._update_mode_hint()
            win.destroy()

        buttons = tk.Frame(win, bg=BG)
        buttons.pack(fill="x", padx=16, pady=(0, 14))
        tk.Label(buttons, text="保存", bg=ACCENT, fg="#1a1200", font=self.f_ui_b, padx=16,
                 pady=5, cursor="hand2").pack(side="right")
        buttons.winfo_children()[0].bind("<Button-1>", lambda e: save())
        cancel = tk.Label(buttons, text="取消", bg=CARD2, fg=MUTED, font=self.f_ui, padx=14,
                          pady=5, cursor="hand2")
        cancel.pack(side="right", padx=(0, 8))
        cancel.bind("<Button-1>", lambda e: win.destroy())
        entry.bind("<Return>", lambda e: save())
        win.bind("<Escape>", lambda e: win.destroy())
