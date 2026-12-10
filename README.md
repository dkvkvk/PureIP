<h1 align="center">PureIP</h1>
<p align="center"><strong>轻量级 IP 纯净度监视、日志风险扫描与网页安全护盾（零第三方运行时依赖 · Windows 绿色单文件版）。</strong></p>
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
- **免 Key 多源检测**：支持多源风险评分、官方 Tor 出口库与单次最多 100 IP 批量扫描。批量源不可用时回退并发单查，单 IP 主源临时失败时可使用 HTTPS 备源。免费 dklyIPdatabase Key 提供更多威胁及滥用标签，Windows 下通过 DPAPI 加密保存。
- **网页安全护盾**：支持本地 OpenPhish 库、可疑网址特征、TLS 验证及本机已有的 IP 信誉信号。Windows 通过 UI Automation 读取前台浏览器公开的地址栏，托盘仅提醒可疑或高危结果，同域名 10 分钟冷却。
- **零外部依赖绿色版**：纯 Python 标准库（`tkinter` + `urllib` + `ctypes`），GitHub Actions 自动构建单文件 `PureIP.exe`。

## 下载

到 [Releases](https://github.com/dkvkvk/dkly-ip-terminal/releases) 下载 `PureIP.exe`（Windows x64，绿色免安装，建议放至 `D:\PureIP\PureIP.exe`）。

## 使用方式

### 用 exe

双击 `PureIP.exe` 后可自动检测当前公网出口。输入 IP 查询归属地，输入纯域名查询 DNS，输入完整 `http://` 或 `https://` 网址运行网页检测。「体检」和「扫描」分别打开深度检测和日志风险排查。

### 自动检查与安装更新

- 默认在启动后检查新版，可在「设置 → 版本与自动更新」暂停自动检查。发现新版时点击标题栏 `↑ vX.Y.Z`，或从托盘打开「检查更新」。「忽略此版」只暂停该版本的自动提醒。
- 查询优先使用 GitHub Releases API。遇到限流或异常时，会改用同仓库发布页的重定向获取正式版本号。
- 从 v2.7.0 开始，Windows 绿色版可选「一键更新并重启」。PureIP 会在当前目录下载并校验新版，退出后由隐藏的助手替换并启动新版。源码运行、其他平台或程序目录不可写时，可另存新版 EXE。
- 下载可取消。PureIP 会检查 Windows PE 文件头，并对 v2.7.0 起的发布校验随附 `SHA256SUMS.txt`。SHA-256 或文件头校验失败时，当前程序会保留。配置及 DPAPI 加密的 API Key 继续沿用。

### 网页护盾与隐私

- Windows 自动护盾默认开启。可在设置、托盘或悬浮球菜单暂停。打开「网页护盾状态」可查看本次运行的域名记录，并把选中域名或上次预警域名加入本地白名单。其他平台可手动检测。
- 自动监测只读前台浏览器公开的地址栏，依赖浏览器的无障碍支持。进程已识别但无法读取地址栏时会跳过。护盾提供提醒，浏览器仍负责页面访问。
- OpenPhish 和 Tor 库整份下载后在内存匹配。网页检测查询系统 DNS，并可与目标站点进行 TLS 握手。检测的网址、访问路径和解析出的 IP 不会提交给第三方信誉接口，最近记录只在内存保留域名、时间和结果。
- 免 Key 日志批量接口使用 HTTP，请仅扫描可提交给该服务的 IP。OpenPhish 社区库和本地风险信号的覆盖有限，未命中表示本次检测暂无相应信号。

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
