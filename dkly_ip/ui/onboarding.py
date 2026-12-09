"""PureIP 5 步可视化新手引导向导（跟随当前主题配色）。"""

import tkinter as tk

from ..status import STATUS_CLEAN, STATUS_RISK, STATUS_WARN
from .widgets import CircleIcon, button


GUIDE_STEPS = (
    {
        "title": "一眼看懂出口纯净度",
        "subtitle": "PureIP 用红 / 黄 / 绿三种状态图标，帮你秒看当前网络是否干净",
        "visual": "statuses",
        "points": (
            "绿色对勾：出口纯净（家庭 / ISP 等普通线路，无匿名或风险标记）",
            "黄色感叹号：仅命中机房托管或中继，适合关注线路属性时参考",
            "红色感叹号：命中 VPN / 代理 / Tor / 威胁 / 滥用，或网络检测失败",
        ),
    },
    {
        "title": "查本机 · 查 IP · 查域名",
        "subtitle": "一个输入框自动识别，支持剪贴板智能直查与本地缓存",
        "visual": None,
        "points": (
            "点「本机」或留空回车 → 实时检测你的当前公网出口 IP 与纯净度",
            "输入 IP（如 8.8.8.8）→ 显示位置、ASN、运营商与风险药丸",
            "输入域名（如 github.com）→ 自动切换展示 A / AAAA / MX / TXT 等 DNS 记录",
            "复制 IP 或网址后切回窗口，直接按回车即可查询；重复查 10 分钟内秒出",
        ),
    },
    {
        "title": "悬浮球 · 主题切换 · 系统托盘",
        "subtitle": "不用时自动缩成桌面圆球，需要时一秒唤出",
        "visual": None,
        "points": (
            "点击其他软件或按 Esc → 约 0.35 秒后自动缩成 58px 圆形悬浮球",
            "单击悬浮球展开面板，按住球体可随意拖动，右键打开快捷菜单",
            "点标题栏「◐」一键切换 3 套配色：极光暗夜 / 云白极简 / 暮紫微光",
            "按 Ctrl+Alt+I 可从任意软件随时唤出，右下角托盘同步显示红/黄/绿状态",
        ),
    },
    {
        "title": "批量日志排查与历史搜索",
        "subtitle": "同时兼顾服务器日志筛查与日常历史回溯",
        "visual": None,
        "points": (
            "点底部「批量」：一次可查最多 10 个 IP，支持导出 Excel 直接打开的 CSV",
            "勾选「从文本中提取 IP」：直接粘贴整段 nginx/防火墙日志，自动去重提取 IPv4/IPv6",
            "点底部「历史」：保存最近 50 条查询，支持按 IP、域名或城市摘要实时搜索",
        ),
    },
    {
        "title": "配置免费 API Key 与巡检（可选）",
        "subtitle": "不填 key 也能直接用；填上免费 key 可解锁完整风险信号",
        "visual": "settings_cta",
        "points": (
            "免费 key 解锁中继 / 威胁 / 滥用标记与极速批量接口（Windows 下 DPAPI 本地加密保存）",
            "在「设置」中可开启定时出口巡检（1 / 5 / 15 分钟），出口变红自动弹窗提醒",
            "可在「设置」中一键开启「开机自启动」与「点关闭按钮隐藏到托盘」",
        ),
    },
)


def open_onboarding_dialog(app):
    """打开 5 步可视化新手引导窗口。"""
    win = app._make_dialog("PureIP 新手引导", (520, 410), (10, 20))
    if win is None:
        return

    p = app.palette
    state = {"index": 0}

    top = tk.Frame(win, bg=p["bg"])
    top.pack(fill="x", padx=20, pady=(16, 6))
    step_badge = tk.Label(top, text="", bg=p["card2"], fg=p["accent"],
                          font=app.f_ui_s, padx=8, pady=2)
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
                         font=app.f_big, anchor="w")
    title_lbl.pack(fill="x", padx=20, pady=(4, 2))
    sub_lbl = tk.Label(win, text="", bg=p["bg"], fg=p["muted"],
                       font=app.f_ui, anchor="w", justify="left", wraplength=475)
    sub_lbl.pack(fill="x", padx=20, pady=(0, 10))

    content_card = tk.Frame(win, bg=p["card"], highlightthickness=1,
                            highlightbackground=p["line"])
    content_card.pack(fill="both", expand=True, padx=20)
    body = tk.Frame(content_card, bg=p["card"])
    body.pack(fill="both", expand=True, padx=14, pady=12)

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

    def render():
        idx = state["index"]
        step = GUIDE_STEPS[idx]
        total = len(GUIDE_STEPS)
        step_badge.configure(text="步骤 %d / %d" % (idx + 1, total))
        for i, lbl in enumerate(dot_labels):
            lbl.configure(fg=p["accent"] if i == idx else p["line"])
        title_lbl.configure(text=step["title"])
        sub_lbl.configure(text=step["subtitle"])

        for child in body.winfo_children():
            child.destroy()

        if step["visual"] == "statuses":
            row = tk.Frame(body, bg=p["card"])
            row.pack(fill="x", pady=(0, 10))
            for level, text, fg in (
                (STATUS_CLEAN, "出口纯净", p["green_fg"]),
                (STATUS_WARN, "机房注意", p["warn_fg"]),
                (STATUS_RISK, "存在风险", p["red"]),
            ):
                col = tk.Frame(row, bg=p["card2"], highlightthickness=1,
                               highlightbackground=p["divider"])
                col.pack(side="left", fill="x", expand=True, padx=4, ipady=6)
                CircleIcon(col, prefix="badge", bg=p["card2"], level=level).pack(pady=(4, 2))
                tk.Label(col, text=text, bg=p["card2"], fg=fg, font=app.f_ui_b).pack()

        for pt in step["points"]:
            prow = tk.Frame(body, bg=p["card"])
            prow.pack(fill="x", pady=3)
            tk.Label(prow, text="•", bg=p["card"], fg=p["accent"],
                     font=app.f_ui_b, anchor="nw").pack(side="left", padx=(0, 6))
            tk.Label(prow, text=pt, bg=p["card"], fg=p["fg"], font=app.f_ui,
                     anchor="w", justify="left", wraplength=425).pack(side="left", fill="x", expand=True)

        if step["visual"] == "settings_cta":
            cta = tk.Frame(body, bg=p["card"])
            cta.pack(fill="x", pady=(10, 0))
            button(cta, "打开设置配置 API Key / 自启动", open_settings_from_guide,
                   bg=p["card2"], fg=p["accent"], font=app.f_ui_b, padx=12, pady=5).pack(anchor="w")

        prev_btn.configure(state="normal" if idx > 0 else "disabled")
        next_btn.configure(text="开始使用" if idx == total - 1 else "下一步 →")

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

    foot = tk.Frame(win, bg=p["bg"])
    foot.pack(fill="x", padx=20, pady=14)
    button(foot, "跳过引导", finish, bg=p["card2"], fg=p["muted"],
           font=app.f_ui, padx=12).pack(side="left")
    next_btn = button(foot, "下一步 →", go_next, bg=p["accent"], fg=p["accent_fg"],
                      font=app.f_ui_b, padx=16)
    next_btn.pack(side="right")
    prev_btn = button(foot, "← 上一步", go_prev, bg=p["card2"], fg=p["fg"],
                      font=app.f_ui, padx=12)
    prev_btn.pack(side="right", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", finish)
    win.bind("<Escape>", lambda e: finish())
    win.bind("<Right>", lambda e: go_next())
    win.bind("<Left>", lambda e: go_prev())
    render()
