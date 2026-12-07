<h1 align="center">dkly IP Terminal</h1>
<p align="center"><strong>轻量级桌面 IP 纯净度监视、地理位置与 DNS 查询悬浮小窗（零外部依赖 · Windows 绿色单文件版）。</strong></p>
<p align="center">
  <a href="https://github.com/dkvkvk/dkly-ip-terminal/releases"><strong>下载 Windows x64 绿色版</strong></a>
  · <a href="#多主题与悬浮球预览">界面预览</a>
  · <a href="#特性">核心特性</a>
  · <a href="#使用">使用方式</a>
  · <a href="CHANGELOG.md">更新记录</a>
</p>

一个跑在本机的 **IP 地理位置 / 出口纯净度 / DNS 查询挂件**，数据来自 [dklyIPdatabase](https://ipinfo.dkly.net)。圆角无边框、可自由拖动、默认置顶，失焦自动缩成 58×58 圆形悬浮球停驻桌面角落；点开输入 IP 或域名回车即可查询。

<p align="center">
  <img src="docs/screenshot.png" alt="dkly IP Terminal 极光暗夜主题主界面" width="460">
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

## 特性

- **圆角卡片与 3 套现代配色**：全新圆角窗口设计与 4 倍超采样抗锯齿状态徽标，内置**极光暗夜 / 云白极简 / 暮紫微光**三套配色，点击标题栏 `◐` 一键切换并自动记忆。
- **圆形悬浮球模式与失焦自动收起**：支持收起为 58×58 透明背景圆形渐变悬浮球（绿对勾 / 黄感叹号 / 红感叹号），默认开启「失去焦点自动缩球」（打开子弹窗或右键菜单时不误缩），支持自由拖动、单击展开与右键快捷菜单。
- **出口纯净度监视与三级状态**：绿色对勾（出口纯净）、黄色感叹号（机房托管 / 中继）、红色感叹号（VPN / 代理 / Tor / 威胁 / 滥用）；启动自动检测本机出口，支持输入框旁「本机」一键检测、定时巡检（1 / 5 / 15 分钟）与出口变更/变红提醒。
- **Windows 系统托盘**：纯 `ctypes` 零依赖托盘图标，同步显示红/黄/绿状态与悬停摘要，右键一键检测或复制本机 IP，支持出口变红气泡提醒与关闭隐藏到托盘。
- **两种查询自动识别**：输入 IP → 地理位置卡 + 纯净度结论与风险标签；输入域名 → A / AAAA / CNAME / MX / NS / TXT / PTR 记录。
- **弱网与代理容错**：内置 OpenSSL 3 代理兼容与瞬时 TLS EOF / 连接断开自动重试（最多 3 次尝试），提升代理环境下稳定性。
- **剪贴板提示与全局唤出**：切回窗口时，空输入框自动提示剪贴板中的 IP、域名或 URL 主机名，按回车直查；同配置目录单实例运行，Windows 支持全局快捷键 `Ctrl+Alt+I` 随时唤出。
- **批量查询与日志提取**：一次查最多 10 个 IP，支持从任意日志文本提取并去重 IPv4/IPv6，一键导出 Excel 兼容的中文表头 CSV。
- **查询历史与右键菜单**：本机保存最近 50 条记录并支持实时搜索过滤；结果区右键可复制 IP / 位置 / 完整结果或在浏览器打开。
- **免 key 可用 & 本地 DPAPI 加密**：基础查询与 DNS 无需 API Key；配置免费 API Key 后解锁完整字段与批量端点，Windows 下自动通过 DPAPI 加密保存。
- **零依赖绿色版**：纯 Python 标准库（`tkinter` + `urllib` + `ctypes`），无需 `pip install`，GitHub Actions 自动构建单文件 `.exe`。

## 下载

到 [Releases](https://github.com/dkvkvk/dkly-ip-terminal/releases) 下载 `dkly-ip-terminal.exe`（Windows x64，绿色免安装）。

## 使用

### 用 exe

双击 `dkly-ip-terminal.exe`，输入 IP 或域名，回车。

### 用源码

需要 Python 3.8+ 和 tkinter。

```bash
python ip_terminal.py            # 打开窗口
python ip_terminal.py 8.8.8.8    # 打开并立即查询
python ip_terminal.py --selftest # 命令行自检，不开窗口
python ip_terminal.py --version  # 查看版本
```

也可用 `--help-window`、`--bulk` 和 `--history` 打开对应窗口。Windows 可双击 `启动.vbs` 或 `启动.bat`。

在同一配置目录再次启动时，正在运行的窗口会展开并置前，接收本次指定的 IP、域名或弹窗参数。不同的临时 `APPDATA` 目录可各自运行一个窗口。`--selftest` 和 `--version` 始终可独立运行。

### 从剪贴板查询

复制 IP、域名或 URL 后切回主窗口。输入框为空时会显示灰色提示，按回车查询，直接输入可清除提示。URL 会取其中的主机名。可在「设置」中关闭「读取剪贴板提示」。

### 批量查询与导出

点「批量」，输入最多 10 个 IP，可用换行、空格、逗号或分号分隔，非法项会标红。处理日志时，勾选「从文本中提取 IP」，程序会按出现顺序提取合法的 IPv4 和 IPv6 并去重，例如 `IP:1.2.3.4` 和 `addr:2001:db8::1`。超过 10 个时会提示提取总数。

查询后点「导出 CSV」选择保存位置。CSV 包含中文表头、查询数据、查询错误和非法输入的原因，可用 Excel 直接打开。

### 搜索历史

点「历史」，在顶部输入 IP、域名或摘要中的文字即可实时过滤，匹配不区分大小写。点「清空历史」会同时清空搜索框。

### 配置 API Key

点窗口右下角「设置」填入 key，可先点「测试」确认有效，保存后生效。清空再保存即可切换回免 key 模式。

免费 key 注册：<https://ipinfo.dkly.net/dashboard/register.php>

配置位于 `%APPDATA%\dkly-ip-terminal\config.json`。Windows 会把旧配置中的明文 key 自动迁移到加密的 `api_key_dpapi` 字段。迁移配置到另一台电脑或另一个 Windows 账户时，按状态栏提示重新填写 key。其他平台沿用明文配置。

以下是窗口设置示例：

```json
{
  "theme": "midnight",
  "topmost": true,
  "geometry": "470x460+2040+120",
  "clipboard_hint": true,
  "global_hotkey": true,
  "auto_check_self": true,
  "auto_shrink_orb": true,
  "alert_on_risk": true,
  "close_to_tray": false,
  "monitor_interval": 0
}
```

## 两种模式的区别

| | 免 key | 带 key |
| :--- | :--- | :--- |
| IP 查询 | ✅ 基础字段 | ✅ 完整字段（货币、EU、公司类型、中继/威胁信号） |
| DNS 查询 | ✅ 可用 | ✅ 可用，走配额 |
| 批量查询 | 最多 10 个，逐个查询，较慢 | 最多 10 个，一次请求 |
| 额度 | 免 key 端点限流 | 按月配额 + 每分钟限流 |

免 key 端点（`/json`、`/{ip}/json`、`/dns/{q}.json`）是平台公开接口，不需要 key。

## 窗口操作

| 操作 | 说明 |
| :--- | :--- |
| 拖动标题栏 / 悬浮球 | 移动窗口或悬浮球位置 |
| `◐` | 循环切换三套配色（极光暗夜 / 云白极简 / 暮紫微光） |
| `📌` / `📍` | 切换窗口置顶（双击标题栏也可） |
| `●` / `Esc` | 收起为 58×58 圆形悬浮球（单击悬浮球恢复展开） |
| 窗口失焦（可选） | 约 0.35 秒后自动缩成悬浮球，可在「设置」中关闭 |
| `Ctrl+Alt+I`（Windows） | 从任意窗口展开并唤出主窗口，可在「设置」中即时开关 |
| `✕` | 退出程序（开启「关闭隐藏到托盘」后最小化到系统托盘） |
| 复制 | 把当前结果复制到剪贴板 |

## 开发与测试

```text
ip_terminal.py             源码入口
dkly_ip/                   配置、HTTP、数据归一化、格式化、状态评估、CSV 导出和输入校验
dkly_ip/ui/                Tkinter 圆角主窗口、悬浮球、三主题配置和对话框
assets/                    托盘图标、4 倍超采样状态徽标与悬浮球贴图
tests/                     离线单元测试和测试数据
build.py                   PyInstaller 打包脚本
.github/workflows/build.yml 构建与发布流程
```

```bash
python -m unittest discover -s tests
python ip_terminal.py --selftest 8.8.8.8 github.com
```

单元测试模拟 HTTP 请求。命令行自检会访问 API，有查询失败时返回非零退出码。

## 构建与发布

在 Windows 上安装构建依赖并打包：

```bash
python -m pip install -r requirements-build.txt
python build.py
```

产物在 `dist/dkly-ip-terminal.exe`。构建前默认运行单元测试，已验证时可用 `python build.py --no-test` 跳过。

GitHub Actions 在 Ubuntu 的 Python 3.8 和 3.12 上运行离线测试，并在 Windows 构建前运行包含真实 DPAPI 和快捷键检查的测试。推送到 `main` 时生成 Actions 构建产物。发布时，将 `dkly_ip/__init__.py` 中的版本号更新并提交，再推送匹配的标签（例如 `v1.5.4`）。标签与版本匹配且构建通过后，exe 会上传到该标签的 Release。

历史版本见 [更新记录](CHANGELOG.md)。

## 数据来源

全部数据来自 [dklyIPdatabase](https://ipinfo.dkly.net) —— 免费、非商业的 IP 地理位置 API。本项目只是它的本地终端外壳，与平台方无隶属关系。

## License

MIT
