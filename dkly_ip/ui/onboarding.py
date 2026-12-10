"""PureIP 箭头指向型一步步新手引导（Driver.js 风格：高亮目标控件 + 带尖角箭头浮层气泡）。"""

import tkinter as tk

from .geometry import screen_bounds
from .widgets import button


ARROW_H = 10
ARROW_W = 18
POPOVER_W = 324
CHROMA = "#010203"

TOUR_STEPS = (
    {
        "target": "btn_self",
        "side": "below",
        "title": "一键查本机 · 查 IP 与域名",
        "desc": "点「本机」实时检测当前公网出口；左侧输入 IP 查归属与纯净度，输入域名查 DNS。复制链接或 IP 后切回窗口，直接回车就能查。",
        "action": ("立即查本机", "check_self_ip", False),
    },
    {
        "target": "card_badge",
        "side": "below",
        "title": "红 / 黄 / 绿状态与 0–100 风险分",
        "desc": "绿对勾 = 出口纯净，黄感叹号 = 机房注意，红感叹号 = VPN/代理/Tor/威胁风险。右上角与进度条实时展示综合风险分，右键卡片可快捷复制。",
        "action": None,
    },
    {
        "target": "btn_min",
        "side": "below",
        "title": "圆形悬浮球与 3 套配色",
        "desc": "点「●」、按 Esc 或切换其他软件时自动缩成圆形悬浮球（单击展开、按住拖动、右键菜单）；点「◐」切换 3 套配色，Ctrl+Alt+I 随时唤出。",
        "action": None,
    },
    {
        "target": "btn_diag",
        "side": "below",
        "title": "深度环境体检与 AI 测速",
        "desc": "点顶部「体检」标签页：一键执行多源交叉验证、DNSBL 黑名单、RDAP 原生 IP、双栈/DNS 泄漏检测与 Claude/ChatGPT/Gemini 测速。",
        "action": ("切到体检页", "open_diagnostics", True),
    },
    {
        "target": "btn_scan",
        "side": "below",
        "title": "入站日志风险扫描与封禁导出",
        "desc": "点顶部「扫描」标签页：导入 Nginx / SSH 日志（单次最多 100 IP），按风险分与频次排序，一键导出 Nginx / iptables / netsh 封禁规则。",
        "action": ("切到扫描页", "open_bulk", True),
    },
    {
        "target": "btn_settings",
        "side": "below",
        "title": "设置、网页护盾与一键自更新",
        "desc": "点顶部「护盾」管理全浏览器网页防护与白名单；点「设置」配主题、开机静默托盘自启、可选免费 Key 以及内嵌一键检测更新。",
        "action": ("切到设置页", "open_settings", True),
    },
)


def open_onboarding_dialog(app):
    """在主窗口上启动带三角尖角箭头的分步气泡指引。"""
    key = "PureIP 新手引导"
    existing = app._dialogs.get(key)
    if existing is not None:
        existing.deiconify()
        existing.lift()
        existing.focus_force()
        return

    app.collapse(False)
    if hasattr(app, "switch_tab"):
        app.switch_tab("home")
    app.root.deiconify()
    app.root.lift()
    app.root.update_idletasks()

    p = app.palette
    win = tk.Toplevel(app.root)
    app._dialogs[key] = win
    win.title(key)
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg=CHROMA)
    try:
        win.attributes("-transparentcolor", CHROMA)
    except tk.TclError:
        win.configure(bg=p["bg"])

    state = {"index": 0, "highlighted": None, "alive": True}

    def restore_highlight():
        prev = state["highlighted"]
        if prev is None:
            return
        widget, orig_thick, orig_bg = prev
        try:
            if widget.winfo_exists():
                widget.configure(highlightthickness=orig_thick, highlightbackground=orig_bg)
        except tk.TclError:
            pass
        state["highlighted"] = None

    def apply_highlight(widget):
        restore_highlight()
        if widget is None:
            return
        try:
            orig_thick = widget.cget("highlightthickness")
            orig_bg = widget.cget("highlightbackground")
            widget.configure(highlightthickness=2, highlightbackground=p["accent"])
            state["highlighted"] = (widget, orig_thick, orig_bg)
        except tk.TclError:
            pass

    def mark_done():
        if not app.cfg.get("onboarding_done"):
            app._save_config(dict(app.cfg, onboarding_done=True))

    def finish():
        restore_highlight()
        mark_done()
        if win.winfo_exists():
            win.destroy()

    def on_destroy(event):
        if event.widget is win:
            state["alive"] = False
            restore_highlight()
            app._dialogs.pop(key, None)

    win.bind("<Destroy>", on_destroy)

    # 上方箭头槽（气泡在目标下方时显示 ▲）
    top_arrow = tk.Canvas(win, height=ARROW_H, width=POPOVER_W, bg=CHROMA,
                          bd=0, highlightthickness=0)
    # 气泡主卡片
    card = tk.Frame(win, bg=p["card"], highlightthickness=2, highlightbackground=p["accent"])
    # 下方箭头槽（气泡在目标上方时显示 ▼）
    bot_arrow = tk.Canvas(win, height=ARROW_H, width=POPOVER_W, bg=CHROMA,
                          bd=0, highlightthickness=0)

    inner = tk.Frame(card, bg=p["card"])
    inner.pack(fill="both", expand=True, padx=13, pady=11)

    head = tk.Frame(inner, bg=p["card"])
    head.pack(fill="x")
    step_lbl = tk.Label(head, text="", bg=p["card2"], fg=p["accent"],
                        font=app.f_tiny, padx=7, pady=1)
    step_lbl.pack(side="left")
    dots = tk.Frame(head, bg=p["card"])
    dots.pack(side="right")
    dot_labels = []

    def jump_to(index):
        if 0 <= index < len(TOUR_STEPS):
            state["index"] = index
            render()

    for i in range(len(TOUR_STEPS)):
        d = tk.Label(dots, text="●", bg=p["card"], fg=p["line"], font=app.f_tiny,
                     padx=2, cursor="hand2")
        d.pack(side="left")
        d.bind("<Button-1>", lambda e, idx=i: jump_to(idx))
        dot_labels.append(d)

    title_lbl = tk.Label(inner, text="", bg=p["card"], fg=p["fg"],
                         font=app.f_ui_b, anchor="w")
    title_lbl.pack(fill="x", pady=(7, 3))
    desc_lbl = tk.Label(inner, text="", bg=p["card"], fg=p["muted"],
                        font=app.f_ui_s, anchor="w", justify="left", wraplength=POPOVER_W - 30)
    desc_lbl.pack(fill="x", pady=(0, 8))

    # 可选快捷体验操作行
    action_row = tk.Frame(inner, bg=p["card"])
    action_btn = button(action_row, "", lambda: None, bg=p["card2"], fg=p["accent"],
                        font=app.f_tiny, padx=8, pady=2)
    action_btn.pack(side="left")

    foot = tk.Frame(inner, bg=p["card"])
    foot.pack(fill="x", pady=(4, 0))
    button(foot, "跳过", finish, bg=p["card2"], fg=p["muted"],
           font=app.f_ui_s, padx=8, pady=3).pack(side="left")

    def go_prev():
        if state["index"] > 0:
            state["index"] -= 1
            render()

    def go_next():
        if state["index"] < len(TOUR_STEPS) - 1:
            state["index"] += 1
            render()
        else:
            finish()

    next_btn = button(foot, "下一步 →", go_next, bg=p["accent"], fg=p["accent_fg"],
                      font=app.f_ui_b, padx=10, pady=3)
    next_btn.pack(side="right")
    prev_btn = button(foot, "← 上一步", go_prev, bg=p["card2"], fg=p["fg"],
                      font=app.f_ui_s, padx=8, pady=3)
    prev_btn.pack(side="right", padx=(0, 6))

    def draw_arrow(canvas, direction, ax):
        canvas.delete("all")
        ax = max(18, min(POPOVER_W - 18, int(ax)))
        half = ARROW_W // 2
        if direction == "up":
            pts = (ax, 1, ax - half, ARROW_H + 1, ax + half, ARROW_H + 1)
            canvas.create_polygon(pts, fill=p["card"], outline=p["accent"], width=2)
            canvas.create_line(ax - half + 2, ARROW_H, ax + half - 2, ARROW_H,
                               fill=p["card"], width=3)
        else:
            pts = (ax - half, -1, ax + half, -1, ax, ARROW_H - 1)
            canvas.create_polygon(pts, fill=p["card"], outline=p["accent"], width=2)
            canvas.create_line(ax - half + 2, 0, ax + half - 2, 0,
                               fill=p["card"], width=3)

    def position_popover():
        if not win.winfo_exists():
            return
        step = TOUR_STEPS[state["index"]]
        target = getattr(app, step["target"], None)
        side = step["side"]

        top_arrow.pack_forget()
        card.pack_forget()
        bot_arrow.pack_forget()
        if side == "below":
            top_arrow.pack(fill="x")
            card.pack(fill="both", expand=True)
        else:
            card.pack(fill="both", expand=True)
            bot_arrow.pack(fill="x")

        win.update_idletasks()
        app.root.update_idletasks()
        pop_w = POPOVER_W
        pop_h = max(win.winfo_reqheight(), 126)
        left, top, right, bottom = screen_bounds(app.root)

        if target is not None and target.winfo_exists():
            tx = target.winfo_rootx()
            ty = target.winfo_rooty()
            tw = max(target.winfo_width(), 16)
            th = max(target.winfo_height(), 16)
            cx = tx + tw // 2
        else:
            cx = app.root.winfo_rootx() + app.root.winfo_width() // 2
            ty = app.root.winfo_rooty() + 60
            th = 24

        px = max(left + 8, min(cx - pop_w // 2, right - pop_w - 8))
        if side == "below":
            py = ty + th + 2
            if py + pop_h > bottom - 8:
                side = "above"
                top_arrow.pack_forget()
                bot_arrow.pack(fill="x")
                py = max(top + 8, ty - pop_h - 2)
        else:
            py = ty - pop_h - 2
            if py < top + 8:
                side = "below"
                bot_arrow.pack_forget()
                card.pack_forget()
                top_arrow.pack(fill="x")
                card.pack(fill="both", expand=True)
                py = min(bottom - pop_h - 8, ty + th + 2)

        arrow_x = cx - px
        if side == "below":
            draw_arrow(top_arrow, "up", arrow_x)
        else:
            draw_arrow(bot_arrow, "down", arrow_x)

        win.geometry("%dx%d+%d+%d" % (pop_w, pop_h, px, py))
        win.lift()

    def trigger_action(method_name, close_after):
        fn = getattr(app, method_name, None)
        if close_after:
            finish()
        if callable(fn):
            fn()

    def render():
        idx = state["index"]
        step = TOUR_STEPS[idx]
        total = len(TOUR_STEPS)

        step_lbl.configure(text="步骤 %d / %d" % (idx + 1, total))
        for i, lbl in enumerate(dot_labels):
            lbl.configure(fg=p["accent"] if i == idx else p["line"])
        title_lbl.configure(text=step["title"])
        desc_lbl.configure(text=step["desc"])

        action = step.get("action")
        if action:
            act_label, method_name, close_after = action
            action_btn.configure(
                text="▸ " + act_label,
                command=lambda m=method_name, c=close_after: trigger_action(m, c),
            )
            if not action_row.winfo_ismapped():
                action_row.pack(fill="x", pady=(0, 6), before=foot)
        else:
            action_row.pack_forget()

        prev_btn.configure(state="normal" if idx > 0 else "disabled")
        next_btn.configure(text="开始使用" if idx == total - 1 else "下一步 →")

        target = getattr(app, step["target"], None)
        apply_highlight(target)
        position_popover()

    def on_root_configure(_event):
        if state["alive"] and win.winfo_exists():
            position_popover()

    app.root.bind("<Configure>", on_root_configure, add="+")
    win.bind("<Escape>", lambda e: finish())
    win.bind("<Right>", lambda e: go_next())
    win.bind("<Return>", lambda e: go_next())
    win.bind("<space>", lambda e: go_next())
    win.bind("<Left>", lambda e: go_prev())
    render()
    win.focus_force()
