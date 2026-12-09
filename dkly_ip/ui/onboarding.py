"""PureIP 5 步紧凑型可视化新手引导向导（自适应高度，兼容高 DPI 缩放）。"""

import tkinter as tk

from ..status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from .widgets import CircleIcon, button


GUIDE_STEPS = (
    {
        "title": "红 / 黄 / 绿状态说明",
        "visual": "statuses",
        "points": (
            "绿色：出口纯净（家庭 / ISP 等正常线路）",
            "黄色：机房托管或中继（注意）",
            "红色：VPN / 代理 / Tor / 威胁或检测失败",
        ),
    },
    {
        "title": "查本机 · 查 IP · 查域名",
        "visual": None,
        "points": (
            "点「本机」或留空回车 → 检测当前公网出口",
            "输入 IP 查位置与风险；输入域名查 DNS 记录",
            "复制 IP 或网址后切回窗口，按回车即可直查",
        ),
    },
    {
        "title": "悬浮球与一键换肤",
        "visual": None,
        "points": (
            "点击其他软件或按 Esc 自动缩成圆形悬浮球",
            "单击球展开、按住球拖动、右键打开快捷菜单",
            "点标题栏「◐」切换 3 套配色；Ctrl+Alt+I 随时唤出",
        ),
    },
    {
        "title": "批量日志与历史搜索",
        "visual": None,
        "points": (
            "点「批量」最多一次查 10 个 IP，支持导出 CSV",
            "勾选「从文本中提取 IP」可直接粘贴日志去重",
            "点「历史」按 IP 或城市关键词实时搜索最近 50 条",
        ),
    },
    {
        "title": "免费 API Key 与自启动",
        "visual": "settings_cta",
        "points": (
            "免 key 即可用；填免费 key 解锁完整风险信号",
            "可在「设置」开启定时巡检与开机自启动",
        ),
    },
)


def open_onboarding_dialog(app):
    """打开紧凑型 5 步可视化新手引导窗口。"""
    win = app._make_dialog("PureIP 新手引导", None, (16, 24))
    if win is None:
        return

    p = app.palette
    state = {"index": 0}

    def mark_done():
        if not app.cfg.get("onboarding_done"):
            app._save_config(dict(app.cfg, onboarding_done=True))

    def finish():
        mark_done()
        win.destroy()

    def open_settings_from_guide():
        mark_done()
        win.destroy()
        app.open_settings()

    # 底部按钮栏先用 side="bottom" 固定占位，高 DPI 下绝不截断
    foot = tk.Frame(win, bg=p["bg"])
    foot.pack(side="bottom", fill="x", padx=14, pady=(8, 12))
    button(foot, "跳过", finish, bg=p["card2"], fg=p["muted"],
           font=app.f_ui_s, padx=10, pady=4).pack(side="left")

    def go_prev():
        if state["index"] > 0:
            state["index"] -= 1
            render()

    def go_next():
        if state["index"] < len(GUIDE_STEPS) - 1:
            state["index"] += 1
            render()
        else:
            finish()

    next_btn = button(foot, "下一步 →", go_next, bg=p["accent"], fg=p["accent_fg"],
                      font=app.f_ui_b, padx=12, pady=4)
    next_btn.pack(side="right")
    prev_btn = button(foot, "← 上一步", go_prev, bg=p["card2"], fg=p["fg"],
                      font=app.f_ui_s, padx=10, pady=4)
    prev_btn.pack(side="right", padx=(0, 6))

    # 顶部步骤进度条
    top = tk.Frame(win, bg=p["bg"])
    top.pack(fill="x", padx=14, pady=(12, 4))
    step_badge = tk.Label(top, text="", bg=p["card2"], fg=p["accent"],
                          font=app.f_ui_s, padx=7, pady=1)
    step_badge.pack(side="left")
    dots_frame = tk.Frame(top, bg=p["bg"])
    dots_frame.pack(side="right")
    dot_labels = []
    for _ in GUIDE_STEPS:
        lbl = tk.Label(dots_frame, text="●", bg=p["bg"], fg=p["dim"],
                       font=app.f_tiny, padx=2)
        lbl.pack(side="left")
        dot_labels.append(lbl)

    title_lbl = tk.Label(win, text="", bg=p["bg"], fg=p["fg"],
                         font=app.f_ui_b, anchor="w")
    title_lbl.pack(fill="x", padx=14, pady=(2, 6))

    content_card = tk.Frame(win, bg=p["card"], highlightthickness=1,
                            highlightbackground=p["line"], width=360)
    content_card.pack(fill="both", expand=True, padx=14)
    body = tk.Frame(content_card, bg=p["card"])
    body.pack(fill="both", expand=True, padx=12, pady=10)

    def render():
        idx = state["index"]
        step = GUIDE_STEPS[idx]
        total = len(GUIDE_STEPS)
        step_badge.configure(text="步骤 %d / %d" % (idx + 1, total))
        for i, lbl in enumerate(dot_labels):
            lbl.configure(fg=p["accent"] if i == idx else p["line"])
        title_lbl.configure(text=step["title"])

        for child in body.winfo_children():
            child.destroy()

        if step["visual"] == "statuses":
            row = tk.Frame(body, bg=p["card"])
            row.pack(fill="x", pady=(0, 8))
            for level, text, fg in (
                (STATUS_CLEAN, "纯净", p["green_fg"]),
                (STATUS_WARN, "注意", p["warn_fg"]),
                (STATUS_RISK, "风险", p["red"]),
            ):
                col = tk.Frame(row, bg=p["card2"], highlightthickness=1,
                               highlightbackground=p["divider"])
                col.pack(side="left", fill="x", expand=True, padx=3, pady=1, ipady=4)
                CircleIcon(col, prefix="badge", bg=p["card2"], level=level).pack(pady=(2, 1))
                tk.Label(col, text=text, bg=p["card2"], fg=fg, font=app.f_ui_s).pack()

        for pt in step["points"]:
            prow = tk.Frame(body, bg=p["card"])
            prow.pack(fill="x", pady=2)
            tk.Label(prow, text="•", bg=p["card"], fg=p["accent"],
                     font=app.f_ui_s, anchor="nw").pack(side="left", padx=(0, 5))
            tk.Label(prow, text=pt, bg=p["card"], fg=p["fg"], font=app.f_ui_s,
                     anchor="w", justify="left", wraplength=330).pack(side="left", fill="x", expand=True)

        if step["visual"] == "settings_cta":
            cta = tk.Frame(body, bg=p["card"])
            cta.pack(fill="x", pady=(8, 0))
            button(cta, "打开设置", open_settings_from_guide,
                   bg=p["card2"], fg=p["accent"], font=app.f_ui_s, padx=10, pady=3).pack(anchor="w")

        prev_btn.configure(state="normal" if idx > 0 else "disabled")
        next_btn.configure(text="开始使用" if idx == total - 1 else "下一步 →")
        win.geometry("")

    win.protocol("WM_DELETE_WINDOW", finish)
    win.bind("<Escape>", lambda e: finish())
    win.bind("<Right>", lambda e: go_next())
    win.bind("<Left>", lambda e: go_prev())
    render()
