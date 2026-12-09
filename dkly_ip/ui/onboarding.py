"""PureIP 箭头指向型一步步新手引导（Driver.js 风格：高亮目标控件 + 带尖角箭头浮层气泡）。"""

import tkinter as tk

from .geometry import screen_bounds
from .widgets import button


ARROW_H = 10
ARROW_W = 18
POPOVER_W = 300
CHROMA = "#010203"

TOUR_STEPS = (
    {
        "target": "btn_self",
        "side": "below",
        "title": "一键查本机 · 查 IP 与域名",
        "desc": "点「本机」检测当前公网出口；在左侧输入框输入 IP 查归属与风险，输入域名查 DNS，复制链接后切回窗口回车可直查。",
    },
    {
        "target": "card_badge",
        "side": "below",
        "title": "红 / 黄 / 绿状态与风险分",
        "desc": "绿对勾 = 出口纯净，黄感叹号 = 机房注意，红感叹号 = VPN/代理/威胁风险；右上角同步展示 0–100 综合风险分。",
    },
    {
        "target": "btn_min",
        "side": "below",
        "title": "悬浮球与一键换肤",
        "desc": "点「●」或点击其他软件自动缩成圆形悬浮球（单击展开、按住拖动、右键菜单）；点「◐」切换 3 套配色；Ctrl+Alt+I 随时唤出。",
    },
    {
        "target": "btn_diag",
        "side": "above",
        "title": "环境体检 · 日志扫描 · 历史",
        "desc": "点「体检」查看多源风险评分、泄漏检测与 AI 测速；「扫描」可导入日志批量排查最多 100 个 IP 并一键导出防火墙封禁规则；「历史」支持实时搜索。",
    },
    {
        "target": "btn_settings",
        "side": "above",
        "title": "免费 API Key 与开机自启",
        "desc": "免 key 即可使用；点「设置」填入免费 key 解锁完整风险信号，并可开启定时巡检、关闭藏托盘与开机自启动。",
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

    state = {"index": 0, "highlighted": None}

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
    inner.pack(fill="both", expand=True, padx=12, pady=10)

    head = tk.Frame(inner, bg=p["card"])
    head.pack(fill="x")
    step_lbl = tk.Label(head, text="", bg=p["card2"], fg=p["accent"],
                        font=app.f_tiny, padx=6, pady=1)
    step_lbl.pack(side="left")
    dots = tk.Frame(head, bg=p["card"])
    dots.pack(side="right")
    dot_labels = []
    for _ in TOUR_STEPS:
        d = tk.Label(dots, text="●", bg=p["card"], fg=p["line"], font=app.f_tiny, padx=1)
        d.pack(side="left")
        dot_labels.append(d)

    title_lbl = tk.Label(inner, text="", bg=p["card"], fg=p["fg"],
                         font=app.f_ui_b, anchor="w")
    title_lbl.pack(fill="x", pady=(6, 3))
    desc_lbl = tk.Label(inner, text="", bg=p["card"], fg=p["muted"],
                        font=app.f_ui_s, anchor="w", justify="left", wraplength=POPOVER_W - 28)
    desc_lbl.pack(fill="x", pady=(0, 10))

    foot = tk.Frame(inner, bg=p["card"])
    foot.pack(fill="x")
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

    def render():
        idx = state["index"]
        step = TOUR_STEPS[idx]
        total = len(TOUR_STEPS)

        step_lbl.configure(text="%d / %d" % (idx + 1, total))
        for i, lbl in enumerate(dot_labels):
            lbl.configure(fg=p["accent"] if i == idx else p["line"])
        title_lbl.configure(text=step["title"])
        desc_lbl.configure(text=step["desc"])
        prev_btn.configure(state="normal" if idx > 0 else "disabled")
        next_btn.configure(text="开始使用" if idx == total - 1 else "下一步 →")

        target = getattr(app, step["target"], None)
        apply_highlight(target)

        top_arrow.pack_forget()
        card.pack_forget()
        bot_arrow.pack_forget()

        side = step["side"]
        if side == "below":
            top_arrow.pack(fill="x")
            card.pack(fill="both", expand=True)
        else:
            card.pack(fill="both", expand=True)
            bot_arrow.pack(fill="x")

        win.update_idletasks()
        app.root.update_idletasks()
        pop_w = POPOVER_W
        pop_h = max(win.winfo_reqheight(), 120)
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

    win.bind("<Escape>", lambda e: finish())
    win.bind("<Right>", lambda e: go_next())
    win.bind("<Left>", lambda e: go_prev())
    render()
