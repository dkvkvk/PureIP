<h1 align="center">PureIP</h1>
<p align="center"><strong>轻量级桌面 IP 纯净度监视、环境体检与入站日志风险扫描工具（零外部依赖 · Windows 绿色单文件版）。</strong></p>
<p align="center">
  <a href="https://github.com/dkvkvk/dkly-ip-terminal/releases"><strong>下载 Windows x64 绿色版 (PureIP.exe)</strong></a>
  · <a href="#多主题与悬浮球预览">界面预览</a>
  · <a href="#核心特性">核心特性</a>
  · <a href="#使用方式">使用方式</a>
  · <a href="CHANGELOG.md">更新记录</a>
</p>

一个跑在本机的 **IP 纯净度监视 / 环境体检 / 入站日志扫描 / DNS 查询挂件**（原 `dkly-ip-terminal`）。圆角无边框、可自由拖动、默认置顶，失焦自动缩成 58×58 圆形悬浮球停驻桌面角落；既能实时守护你的**出口 IP 干净度**，也能批量排查服务器日志中的**高危入站 IP** 并一键生成防火墙封禁规则。

<p align="center">
  <img src="docs/screenshot.png" alt="PureIP 极光暗夜主题主界面" width="460">
</p>

## 多主题与悬浮球预览

<table>
  <tr>
    <td width="33.3%" align="center">
      <img src="docs/screenshots/theme-midnight.png" alt="极光暗夜主题 — 机房托管状态"><br>
      <sub><b>极光暗夜（Midnight）</b><br>IP 归属与机房托管标记</sub>
    </td>
    <td width="33.3%" align="center">
      <img src="docs/screenshots/theme-snow.png" alt="云白极简主题 — 本机出口纯净"><br>
      <sub><b>云白极简（Snow）</b><br>本机出口纯净状态</sub>
    </td>
    <td width="33.3%" align="center">
      <img src="docs/screenshots/theme-violet.png" alt="暮紫微光主题 — 域名 DNS 查询"><br>
      <sub><b>暮紫微光（Violet）</b><br>域名 DNS 记录自动识别</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/floating-orb.png" alt="58x58 圆形悬浮球三态展示（出口纯净 / 机房中继 / 代理风险）" width="600"><br>
  <sub><b>圆形悬浮球模式</b> · 点击标题栏 <code>●</code>、按 <code>Esc</code> 或窗口失焦约 0.35 秒后自动收缩，自由拖动、单击展开、右键快捷操作</sub>
</p>

## 核心特性

- **五维严格纯净度评分（0–100 风险分）**：聚合 `dklyIPdatabase`、`ipapi.is`、`ip-api.com` 三源交叉验证，结合 PTR 反向解析、ASN/组织特征识别、实时 DNSBL 黑名单与环境/AI 风控实测，统一输出绿/黄/红三态与 0–100 风险分。
- **深度环境体检**：一键检测原生/广播 IP（RDAP）、IPv4/IPv6 双栈分流泄漏、DNS 出口泄漏、时区与系统语言一致性，并实测 Claude / ChatGPT / Gemini / Google / GitHub 连通性与风控状态。
- **入站日志风险扫描 & 防火墙封禁规则导出**：支持导入 `.log / .txt / .csv / .json`（Nginx / SSH / 防火墙日志）或直接粘贴文本，自动提取公网 IP、统计频次并并发扫描最多 **100 个唯一 IP**；按风险分与频次自动排序，支持风险筛选、双击回主窗深度复核、导出增强 CSV，以及一键生成 **Nginx `deny` / Linux `iptables` / Windows `netsh` / 纯 IP** 封禁规则。
- **圆形悬浮球与 3 套现代配色**：圆角卡片 + 4 倍超采样丝绒感状态徽标，内置**极光暗夜 / 云白极简 / 暮紫微光**三套配色（标题栏 `◐` 一键切换）；失焦自动缩成 58×58 透明圆形悬浮球，自由拖动、单击展开、右键快捷菜单。
- **箭头指向型新手引导**：首次启动（或帮助窗口重看）以 Driver.js 风格高亮主界面真实控件，带三角尖角箭头气泡一步步上手。
- **Windows 系统托盘、全局热键与开机自启**：纯 `ctypes` 零依赖托盘图标，同步显示红/黄/绿状态与出口变红气泡提醒；支持 `Ctrl+Alt+I` 全局唤出、单实例运行与注册表开机自启动。
- **剪贴板智能提示 & 10 分钟本地缓存**：切回窗口时，空输入框自动提示剪贴板中的 IP、域名或 URL 主机名；重复查询同一 IP/域名 10 分钟内秒出。
- **免 key 可用 & DPAPI 加密**：基础查询与 DNS 无需 API Key；配置免费 Key 后解锁完整安全字段与批量端点，Windows 下通过 DPAPI 本机加密保存。
- **零外部依赖绿色版**：纯 Python 标准库（`tkinter` + `urllib` + `ctypes`），GitHub Actions 自动构建单文件 `PureIP.exe`。

## 下载

到 [Releases](https://github.com/dkvkvk/dkly-ip-terminal/releases) 下载 `PureIP.exe`（Windows x64，绿色免安装，建议放至 `D:\PureIP\PureIP.exe`）。

## 使用方式

### 用 exe

双击 `PureIP.exe`，自动检测当前公网出口纯净度；输入 IP 或域名回车即可查询，点底部「体检」或「扫描」进入深度检测与日志风险排查。

### 用源码

需要 Python 3.8+ 和 tkinter。

```bash
python ip_terminal.py            # 打开窗口
python ip_terminal.py 8.8.8.8    # 打开并立即查询
python ip_terminal.py --bulk     # 直接打开入站日志风险扫描窗口
python ip_terminal.py --history  # 直接打开查询历史窗口
python ip_terminal.py --selftest # 命令行自检，不开窗口
python ip_terminal.py --version  # 查看版本
```

在同一配置目录再次启动时，正在运行的窗口会展开并置前，接收本次指定的 IP、域名或弹窗参数。

## 运行测试

所有单元测试均为离线 Mock 测试，不依赖外网：

```bash
python -m unittest discover -s tests -v
```

## 开源协议

MIT
