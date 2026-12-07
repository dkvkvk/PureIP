# dkly IP Terminal

一个跑在本机的 **IP 地理位置 / DNS 查询小窗**，数据来自 [dklyIPdatabase](https://ipinfo.dkly.net)。

无边框、可拖动、默认置顶，像挂件一样停在桌面角落；输入 IP 或域名回车即可。

![screenshot](docs/screenshot.png)

## 特性

- **出口纯净度监视与状态图标**：绿色对勾（纯净）、黄色感叹号（机房托管/中继）、红色感叹号（VPN/代理/Tor/威胁/滥用）；启动自动检测本机出口，支持定时巡检、变更提示与收起态状态条
- **Windows 系统托盘**：托盘同步显示红/黄/绿状态图标与悬停摘要，右键可一键检测或复制本机 IP，支持出口变红气泡提醒与关闭隐藏到托盘
- **两种查询自动识别**：输入 IP → 地理位置卡 + 纯净度结论；输入域名 → DNS 记录
- **剪贴板提示**：切回窗口时，空输入框可提示剪贴板中的 IP 或域名，按回车查询
- **窗口唤出**：同一配置目录只运行一个窗口，重复启动会转发查询或弹窗指令。Windows 支持全局快捷键 Ctrl+Alt+I
- **批量查询**：一次查最多 10 个 IP，支持从日志提取 IPv4 和 IPv6，可导出 Excel 兼容的 CSV
- **查询历史**：本机保存最近 50 条，支持按查询内容和摘要搜索，点击条目即可重查
- **右键菜单**：结果区右键复制 IP / 复制位置 / 完整结果 / 浏览器打开
- **免 key 也能用**：支持 IP、DNS 和逐个批量查询。免费 API key 提供完整字段、DNS 额度和批量端点
- **匿名/风险标记**：VPN、代理、Tor、机房托管、中继、威胁、滥用，一眼看清
- **本地设置**：保存窗口位置与展开尺寸、置顶状态和 API key。Windows 使用 DPAPI 加密本地 API key
- **零依赖**：纯 Python 标准库（tkinter + urllib + ctypes），不需要 pip install
- **绿色版**：单文件 exe 由 GitHub Actions 自动构建，下载即用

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

在同一配置目录再次启动时，正在运行的窗口会展开并置前，接收本次指定的 IP、域名或弹窗参数。不同的临时 APPDATA 目录可各自运行一个窗口。`--selftest` 和 `--version` 始终可独立运行。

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

以下是窗口设置示例。

```json
{
  "topmost": true,
  "geometry": "470x400+2040+120",
  "clipboard_hint": true,
  "global_hotkey": true,
  "auto_check_self": true,
  "alert_on_risk": true,
  "close_to_tray": false,
  "monitor_interval": 0
}
```

## 两种模式的区别

| | 免 key | 带 key |
|---|---|---|
| IP 查询 | ✅ 基础字段 | ✅ 完整字段（货币、EU、公司类型、中继/威胁信号） |
| DNS 查询 | ✅ 可用 | ✅ 可用，走配额 |
| 批量查询 | 最多 10 个，逐个查询，较慢 | 最多 10 个，一次请求 |
| 额度 | 免 key 端点限流 | 按月配额 + 每分钟限流 |

免 key 端点（`/json`、`/{ip}/json`、`/dns/{q}.json`）是平台公开接口，不需要 key。

## 窗口操作

| 操作 | 说明 |
|---|---|
| 拖动标题栏 | 移动窗口 |
| 📌 / 📍 | 切换置顶（双击标题也可） |
| — / ▢ | 收起为标题条 / 恢复展开尺寸 |
| Esc | 收起 |
| Ctrl+Alt+I（Windows） | 从任意窗口展开并唤出主窗口。在「设置」可立即开启或关闭 |
| ✕ | 退出 |
| 复制 | 把当前结果复制到剪贴板 |

## 开发与测试

```text
ip_terminal.py             源码入口
dkly_ip/                   配置、HTTP、数据归一化、格式化、CSV 导出和输入校验
dkly_ip/ui/                Tkinter 主窗口和对话框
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

在 Windows 上安装构建依赖并打包。

```bash
python -m pip install -r requirements-build.txt
python build.py
```

产物在 `dist/dkly-ip-terminal.exe`。构建前默认运行单元测试，已验证时可用 `python build.py --no-test` 跳过。

GitHub Actions 在 Ubuntu 的 Python 3.8 和 3.12 上运行离线测试，并在 Windows 构建前运行包含真实 DPAPI 和快捷键检查的测试。推送到 `main` 时生成 Actions 构建产物。发布时，将 `dkly_ip/__init__.py` 中的版本号更新并提交，再推送匹配的标签，例如 `v1.3.1`。标签与版本匹配且构建通过后，exe 会上传到该标签的 Release。

历史版本见 [更新记录](CHANGELOG.md)。

## 数据来源

全部数据来自 [dklyIPdatabase](https://ipinfo.dkly.net) —— 免费、非商业的 IP 地理位置 API。本项目只是它的本地终端外壳，与平台方无隶属关系。

## License

MIT
