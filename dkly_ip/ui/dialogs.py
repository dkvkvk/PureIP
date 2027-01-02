"""The main window's help and onboarding utilities."""

import tkinter as tk

from .. import __version__
from .geometry import screen_bounds
from .onboarding import open_onboarding_dialog
from .widgets import button, set_icon


class Dialogs:
    def _dialog_card(self, parent):
        p = self.palette
        frame = tk.Frame(parent, bg=p["card"], highlightthickness=1,
                         highlightbackground=p["line"])
        frame.pack(fill="both", expand=True, padx=16)
        return frame

    def _make_dialog(self, title, size, offset):
        existing = self._dialogs.get(title)
        if existing is not None:
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return None

        p = self.palette
        win = tk.Toplevel(self.root)
        self._dialogs[title] = win
        win.title(title)
        win.configure(bg=p["bg"])
        win.attributes("-topmost", self.topmost)
        win.resizable(False, False)
        set_icon(win, pack=p.get("icon_pack", ""))

        def place():
            nonlocal place_job
            place_job = None
            self.root.update_idletasks()
            left, top, right, bottom = screen_bounds(self.root)
            width, height = size or (win.winfo_reqwidth(), win.winfo_reqheight())
            x = max(left, min(self.root.winfo_x() + offset[0], right - width))
            y = max(top, min(self.root.winfo_y() + offset[1], bottom - height))
            dimensions = "%dx%d" % (width, height) if size else ""
            win.geometry(dimensions + "+%d+%d" % (x, y))

        def close(event):
            if event.widget is win:
                if place_job is not None:
                    win.after_cancel(place_job)
                self._dialogs.pop(title, None)

        place_job = win.after_idle(place)
        win.bind("<Destroy>", close)
        win.bind("<Escape>", lambda e: win.destroy())
        return win

    def open_guide(self):
        open_onboarding_dialog(self)

    def open_help(self):
        win = self._make_dialog("帮助", (460, 450), (20, 24))
        if win is None:
            return
        p = self.palette

        foot = tk.Frame(win, bg=p["bg"])
        foot.pack(side="bottom", fill="x", padx=16, pady=12)

        def replay_guide():
            win.destroy()
            self.open_guide()

        button(foot, "一步步新手引导", replay_guide, bg=p["card2"], fg=p["accent"],
               font=self.f_ui_b, padx=14).pack(side="left")
        button(foot, "知道了", win.destroy, bg=p["accent"], fg=p["accent_fg"],
               font=self.f_ui_b, padx=20).pack(side="right")

        tk.Label(win, text="PureIP · 使用帮助", bg=p["bg"], fg=p["accent"],
                 font=self.f_big, anchor="w").pack(fill="x", padx=16, pady=(12, 8))

        frame = self._dialog_card(win)
        text = tk.Text(frame, bg=p["card"], fg=p["fg"], font=self.f_ui_s, relief="flat", bd=0,
                       highlightthickness=0, wrap="char", padx=12, pady=10, width=1, height=1)
        scroll = tk.Scrollbar(frame, command=text.yview, bg=p["card2"], troughcolor=p["card"],
                              width=10)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        text.configure(yscrollcommand=scroll.set)

        help_text = (
            "【出口纯净度与状态图标】\n"
            "· 绿色对勾：出口纯净（无 VPN/代理/Tor/托管/威胁标记）\n"
            "· 黄色感叹号：仅命中机房托管或中继（注意）\n"
            "· 红色感叹号：命中 VPN / 代理 / Tor / 威胁 / 滥用，或检测失败\n"
            "· 点输入框旁「本机」可随时实时检测当前出口；重复查同一 IP/域名 10 分钟内走本地缓存秒出\n"
            "· Windows 托盘同步显示红/黄/绿状态图标，右键可快速检测或复制本机 IP\n\n"
            "【怎么查】\n"
            "· 输入 IP（如 8.8.8.8）→ 地理位置卡片 + 纯净度结论\n"
            "· 输入域名（如 github.com）→ DNS 记录：A/AAAA/MX/NS/TXT 等\n"
            "· 留空直接查询 → 查本机公网 IP\n"
            "· 切回窗口时，空输入框可提示剪贴板中的 IP 或域名，回车直接查询\n"
            "· 结果区右键：复制 IP / 复制位置 / 浏览器打开\n\n"
            "【Claude 安全访问】\n"
            "· 点顶部「Claude」或按 Ctrl+7，自动检查网页、接口、登录授权和官方状态。无需账号或密钥。\n"
            "· 点「一键全检」测出口、DNS、双栈和 WebRTC。默认浏览器会打开一次，结果自动返回。点「解析」查看建议。\n"
            "· 全检会直测双栈，可能不经过系统 HTTP 代理。回显及 STUN 服务能看到各自连接的来源 IP。\n"
            "· 换网后按 F5 重新检查。证书或跳转异常时，请暂勿输入账号或密钥。\n"
            "· 「WebRTC 自检」只在浏览器本地检查地址可见性。网络可达无法证明账号状态。\n\n"
            "【入站日志风险扫描 / 历史】\n"
            "· 点底部「扫描」：支持导入 .log/.txt/.csv/.json 日志或粘贴文本，自动提取公网 IP 并统计频次（单次最多 100 个）\n"
            "· 免 Key 支持多源风险评分、官方 Tor 库与 100 IP 极速批量扫描。免费 dklyIPdatabase Key 可补充更多威胁与滥用细分标签\n"
            "· 输入完整 HTTP 或 HTTPS 网址可手动检测。Windows 可在托盘或悬浮球右键查看、暂停网页护盾或信任域名\n"
            "· 扫描结果按风险分与出现频次自动排序，支持按高风险/注意/纯净筛选，双击任意 IP 可在主窗深度复核\n"
            "· 支持导出含风险分的 CSV，以及一键生成 Nginx deny / iptables / Windows netsh / 纯 IP 封禁规则\n"
            "· 点底部「历史」：最近 50 条查询，支持按查询内容或摘要实时搜索\n\n"
            "【API Key】\n"
            "· 在「设置」填入 dklyIPdatabase 的免费 key，可先点「测试」确认有效，再保存\n"
            "· 免费注册：ipinfo.dkly.net/dashboard/register.php\n"
            "· Windows 使用 DPAPI 在本机加密保存 key\n\n"
            "【窗口与悬浮球】\n"
            "· 拖标题栏移动；双击标题或点 📌 切换置顶\n"
            "· 点「◐」一键切换 3 套配色（极光暗夜 / 云白极简 / 暮紫微光）\n"
            "· 点「●」、按 Esc 或点击其他软件自动缩成圆形悬浮球；单击球展开，按住球拖动，右键打开菜单\n"
            "· Windows 按 Ctrl+Alt+I 随时唤出窗口；可在「设置」开启开机自启动\n\n"
            "【数据来源】\n"
            "dklyIPdatabase — 免费非商业 IP 地理位置 API\n"
            "ipinfo.dkly.net  ·  PureIP v" + __version__ + "\n"
        )
        text.insert("1.0", help_text)
        text.configure(state="disabled")
