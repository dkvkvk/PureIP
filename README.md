<h1 align="center">PureIP</h1>
<p align="center"><strong>轻量级桌面 IP 纯净度监视、环境体检、入站日志风险扫描与全浏览器网页安全护盾</strong></p>
<p align="center">
  零第三方运行时依赖 · Windows 绿色单文件版 · 免 API Key 开箱即用
</p>
<p align="center">
  <a href="https://github.com/dkvkvk/PureIP/releases/latest"><strong>下载最新版 PureIP.exe</strong></a>
  · <a href="#核心功能">核心功能</a>
  · <a href="#免-key-与带-key-对比">免 Key 能力</a>
  · <a href="#4-套皮肤与悬浮球">皮肤与悬浮球</a>
  · <a href="#快速开始">快速开始</a>
  · <a href="CHANGELOG.md">更新记录</a>
</p>

**PureIP** 是一款面向日常网络守护与运维排查的轻量级 Windows 桌面工具。采用 **Gradient Tech Minimalism** 与 **Carbon Signal** 双视觉体系、**统一单窗口多标签界面**，不用时自动缩成 **58×58 透明开放圆环悬浮球**驻留桌面角落；既能实时守护你的**出口 IP 纯净度与浏览器网页安全**，也能一键排查服务器日志中的**高危入站 IP** 并生成防火墙封禁规则。

---

## 核心功能

### 1. 五维严格 IP 纯净度评分（0–100 风险分）
- **多源交叉验证**：综合 `dklyIPdatabase`、`ip-api.com`、`ipapi.is`、`ipwho.is`（自动容灾备源），结合 **PTR 反向解析**、**ASN / 组织机房特征库**、**Tor 官方出口节点库（离线秒判）**与 **5 个实时 DNSBL 黑名单**，统一输出 0–100 风险分与红 / 黄 / 绿三态结论。
- **Open Orbit 开放式渐变圆环仪表**：主卡片与体检页采用 270° 开放式渐变圆环直观展示风险分，检测中平滑旋转。
- **三种输入自动识别**：输入 IP → 归属地与纯净度评估；输入域名 → A / AAAA / CNAME / MX / NS / TXT / PTR 全记录；输入完整 `https://...` 网址 → 网页安全体检。

### 2. 深度环境体检 & AI 服务实测
- **泄漏与原生检测**：RDAP 注册国家比对（识别疑似广播/非原生 IP）、IPv4/IPv6 双栈分流泄漏检测、系统 DNS 出口泄漏检测、系统时区与语言一致性比对。
- **AI 与常用服务并发测速**：实测 Claude、ChatGPT、Gemini、Google、GitHub 连通状态、延迟与地区/风控拦截，支持一键复制完整体检报告。

#### Claude 安全访问

使用 Claude 网页或 Claude Code 前，点顶部 **Claude** 或按 **Ctrl+7**，也可以从悬浮球右键菜单进入。页面会自动执行约 5 秒的基础检查，无需填写 Key。要检查公网出口、DNS、IPv6 和 WebRTC，点左下角 **一键全检**。基础检查进行中也能直接点，保留自动打开的浏览器页面，待它提示完成后返回 PureIP。点任意一行的 **解析** 查看原因和下一步建议。

1. 看顶部结论。若入口可连接，点「打开 Claude」前往固定的 [Claude 登录页](https://claude.ai/login)。如有证书错误或异常跳转，先检查网络，暂勿输入账号或密钥。
2. 看具体项目。分别检查网页登录、Claude API 和控制台登录入口，并对照 [Claude 官方服务状态](https://status.claude.com/)。匿名 GET 返回预期的 401 或 405 只代表接口有响应。遇到网页验证时由用户在官方页面完成，程序不会尝试通过验证。
3. 换网后点「重新检查」。PureIP 通过 [ipwho.is 的 HTTPS 接口](https://ipwhois.io/documentation) 查询当前公网出口、地区和时差，与本次运行上一次成功获取的出口对比。变化或超过 60 秒时需要复查。地区提示参考 [Anthropic 支持地区政策](https://www.anthropic.com/legal/supported-regions) 的 2026-11-12 版本，出口位置不能证明实际使用资格。
4. 需要重测完整项目时，再点「一键全检」。点「重新检查」或按 F5 只重测基础项。换肤或切页不会重复打开浏览器，超过 60 秒的全检报告仍可查看，重新全检后才会刷新。

| 全检项目 | 如何看结果 |
| --- | --- |
| 公网出口与信誉 | 比对本次与上次的出口，用 Tor 出口库及 ipapi.is 核对当前地址。机房或代理标签本身不代表滥用。 |
| 系统 DNS 与实际解析 | 前者显示本机配置，后者通过 [Akamai 的 DNS 诊断查询](https://www.akamai.com/blog/developers/introducing-new-whoami-tool-dns-resolver-information) 观察递归服务器。公共解析器可能跨区，浏览器也可能使用独立的加密 DNS。 |
| IPv4 / IPv6 | 独立探测两条系统线路并核对地区。超时显示「未确认」，只有系统明确报告无路由才显示无可用路由。 |
| 浏览器出口与 WebRTC | 先比较默认浏览器与本机的同协议公网地址，再对比该浏览器 WebRTC 与 HTTPS 的同协议地址。内网地址可见和公网出口不同分开提示。 |

**全检会联网。** 系统双栈检测使用 ipify 直连回显，可能不经过系统 HTTP 代理。由 ipwho.is 查询系统出口及递归 DNS 公网地址的地区。默认浏览器会访问 ipify 和 [Cloudflare 公共 STUN 服务](https://developers.cloudflare.com/realtime/turn/)，各服务能看到对应连接的来源 IP。浏览器只把本次检测结果发给临时的本机回环地址。PureIP 不会把浏览器候选地址转交给第三方，不请求摄像头或麦克风权限，不读取浏览历史。页面超时或无法获取地址时保留其他检查结果。

如果只想在浏览器本地查看地址可见性，点「WebRTC 自检」。该独立页面不连接外部 STUN 或 TURN 服务，结果只在浏览器显示。

**隐私与边界**  专项检查不登录、不调用模型，不读取 Claude 会话文件或 API Key，不修改网络、代理和时区。它只识别 PureIP 进程可见的自定义 API 地址和 Node 证书校验设置，不访问自定义地址。「复制摘要」省略完整 IP、DNS 地址和网关地址。浏览器、Claude Code 和 PureIP 可能走不同线路。DNS 配置和本地 WebRTC 结果都不能证明不存在泄漏，网络可达也不能预测账号状态。

### 3. 入站日志风险扫描器 & 防火墙封禁规则导出
- **一键批量检查**：复制 IP 列表或日志文字，打开「扫描」并点「扫描剪贴板」。查自己当前的公网出口时，点「首页」→「本机」。
- **日志导入与频次统计**：支持直接导入 `.log / .txt / .csv / .json`（Nginx / SSH / 防火墙日志）或粘贴文本，自动提取公网 IP、统计出现频次并可选忽略内网/回环地址。
- **100 IP 极速批量扫描**：免 Key 直接走 `ip-api.com/batch`（单次请求查最多 100 个唯一 IP）+ 官方 Tor 库，支持实时进度条与一键中止。
- **风险排序与联动复核**：按风险分与频次自动置顶高危 IP，提供风险筛选标签，双击任意结果行可切回「首页」深度复核。
- **一键导出封禁规则**：支持复制或保存 **Nginx `deny`**、**Linux `iptables / ip6tables`**、**Windows `netsh`** 与 **纯 IP 列表**，以及含风险分和扣分原因的增强 CSV。

### 4. 全浏览器网页安全护盾
- **无感跨浏览器监测**：通过 Windows 原生 UI Automation 监听 Chrome、Edge、Firefox、Brave、Vivaldi、Opera、Tabbit 等主流浏览器前台网址——**无需装浏览器扩展、不装根证书、不改系统代理（与 Clash TUN 完美共存）**。
- **多维本地隐私检测**：结合 **OpenPhish 社区钓鱼库（拉取至本机内存离线比对，不上传浏览记录）**、钓鱼 URL 启发式规则、HTTPS/TLS 证书校验与落地 IP 风险评估；安全网页静默不打扰，发现可疑/高危即时弹出气泡提醒，支持白名单增删管理。

### 5. 桌面效率与系统集成
- **统一单窗口多标签**：顶部导航栏一键切换 **首页 / 体检 / 扫描 / 护盾 / 历史 / 设置 / Claude**。
- **开机自启动（支持静默进托盘）**：设置页一键开启开机自启与「开机时静默隐藏到托盘」（`--minimized`），开机无闪屏直驻系统托盘，后台照常运行守护。
- **自动检测更新 & 一键热更新重启**：启动静默检查 GitHub Releases（支持 403 限流自动回退），发现新版时标题栏与托盘提醒；点击「一键更新并重启」自动下载、校验 PE 文件头与 `SHA256SUMS.txt`，原地替换并重启。
- **剪贴板提示、热键与单实例**：空输入框回车直查剪贴板 IP/域名/链接；全局快捷键 `Ctrl+Alt+I` 随时唤出；10 分钟本地缓存；6 步箭头指向型新手引导。

---

## 4 套皮肤与悬浮球

点击标题栏 **`◐`** 或在「设置」→「界面配色」中实时切换，标签页、状态徽标、悬浮球、窗口和系统托盘同步换肤：

| 皮肤 | 风格 | 图标体系 |
| --- | --- | --- |
| **极光暗夜 (Midnight)** | 深色中性基底 + 青绿渐变 | Open Orbit 透明开放圆环 |
| **云白极简 (Snow)** | 浅色清爽基底 + 青绿点缀 | Open Orbit 透明开放圆环 |
| **暮紫微光 (Violet)** | 暗紫微光基底 + 紫青渐变 | Open Orbit 透明开放圆环 |
| **碳黑信号 (Carbon Signal)** | `#09090B` 纯碳黑 + 翡翠青 / 柠檬黄 / 珊瑚红 / 极光紫 | Carbon Signal 专属白→霓虹渐变图标包 |

- **圆形悬浮球模式**：点击标题栏 `●`、按 `Esc` 或切换其他软件约 0.35 秒后自动缩成 58×58 透明悬浮球；支持自由拖动、单击展开、右键快捷菜单。

### 窗口快捷键

| 快捷键 | 操作 |
| --- | --- |
| `Ctrl+1`–`Ctrl+6` | 依次切到首页、体检、扫描、护盾、历史、设置 |
| `Ctrl+7` | 打开 Claude 安全访问 |
| `Ctrl+F` | 在首页或历史页聚焦当前搜索框 |
| `F5` / `Ctrl+R` | 在首页重查本机，在体检页或 Claude 页重新检查，在护盾页刷新记录 |
| `Esc` | 关闭当前引导，或将主窗口缩为悬浮球 |

---

## 免 Key 与带 Key 对比

| 能力 | 免 Key 模式（默认） | 填入免费 `dklyIPdatabase` Key |
| --- | --- | --- |
| 多源风险评分 + 官方 Tor 库 + DNSBL + PTR | 完整支持 | 完整支持 + 补充威胁/滥用/攻击源细分标签 |
| 深度环境体检 & AI 平台测速 | 完整支持 | 完整支持 |
| 100 IP 入站日志风险扫描 & 封禁规则导出 | 完整支持（`ip-api.com/batch`） | 完整支持（`dklyIPdatabase /bulk`） |
| 全浏览器网页安全护盾 & DNS 查询 | 完整支持 | 完整支持 |
| 地理详情（经纬度 / 邮编 / 网段） | 基础字段 | 完整字段（Key 经 Windows DPAPI 本机加密保存） |

---

## 快速开始

### Windows 绿色版（推荐）
1. 前往 [Releases](https://github.com/dkvkvk/PureIP/releases/latest) 下载 `PureIP.exe`（建议放至 `D:\PureIP\PureIP.exe`）。
2. 双击运行即可，首次启动可跟随 6 步箭头指引快速上手。

### 源码运行与命令行参数
需要 Python 3.8+（含标准库 `tkinter`，**无需 `pip install` 任何第三方依赖**）：

```bash
python ip_terminal.py              # 启动主窗口
python ip_terminal.py --minimized  # 静默启动并最小化到系统托盘
python ip_terminal.py 8.8.8.8      # 打开并立即查询指定 IP / 域名 / 网址
python ip_terminal.py --diag       # 直接切到「体检」标签页
python ip_terminal.py --claude     # 打开 Claude 安全访问并检查网络
python ip_terminal.py --bulk       # 直接切到「扫描」标签页
python ip_terminal.py --history    # 直接切到「历史」标签页
python ip_terminal.py --guide      # 重新打开 6 步箭头新手引导
python ip_terminal.py --selftest   # 命令行自检（不打开窗口）
python ip_terminal.py --version    # 查看当前版本号
```

### 运行离线单元测试
单元测试不依赖外网。单实例测试使用本机回环连接，WebRTC 模拟测试在有 Node.js 的环境中运行，使用软件无需安装 Node.js。

```bash
python -m unittest discover -s tests -v
```

### 代码组织

- `dkly_ip/ui/main_window.py` 管理窗口状态和七页导航，`ui/home_view.py` 负责首页查询与结果展示，`ui/pages/` 按页面组织其他功能。
- `dkly_ip/claude_check.py` 负责 Claude 访问检查与摘要，`assets/webrtc.html` 是随程序打包的本地浏览器自检页。
- `ui/desktop_services.py` 管理托盘、全局热键、巡检、网页护盾和静默更新。
- `dkly_ip/net.py` 提供共享 TLS 上下文和响应体限制，`dkly_ip/cache.py` 提供线程安全的有界缓存。设置页的「清缓存」可清除查询、体检、护盾和情报库缓存。

### 本地打包单文件 EXE
```bash
pip install -r requirements-build.txt
python build.py
```

---

## 开源协议

MIT
