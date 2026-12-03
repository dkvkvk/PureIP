# dkly IP Terminal

一个跑在本机的 **IP 地理位置 / DNS 查询小窗**，数据来自 [dklyIPdatabase](https://ipinfo.dkly.net)。

无边框、可拖动、默认置顶，像挂件一样停在桌面角落；输入 IP 或域名回车即可。

![screenshot](docs/screenshot.png)

## 特性

- **两种查询自动识别**：输入 IP → 地理位置卡；输入域名 → DNS 记录
- **批量查询**：点底部「批量」，一次查最多 10 个 IP，表格展示国家/城市/ASN/ISP/风险标记
- **查询历史**：点底部「历史」，最近 50 条一键重查，本机持久化
- **右键菜单**：结果区右键复制 IP / 复制位置 / 完整结果 / 浏览器打开
- **免 key 也能用**：IP 查询走免 key 端点；填上免费 API key 后解锁完整字段、DNS 额度与批量
- **匿名/风险标记**：VPN、代理、Tor、机房托管、中继、威胁、滥用，一眼看清
- **窗口状态记忆**：位置、置顶开关、API key 全部记在本地
- **零依赖**：纯 Python 标准库（tkinter + urllib），不需要 pip install
- **绿色版**：单文件 exe 由 GitHub Actions 自动构建，下载即用

## 下载

到 [Releases](https://github.com/dkvkvk/dkly-ip-terminal/releases) 下载 `dkly-ip-terminal.exe`（Windows x64，绿色免安装）。

## 使用

### 用 exe

双击 `dkly-ip-terminal.exe`，输入 IP 或域名，回车。

### 用源码

```bash
python ip_terminal.py            # 打开窗口
python ip_terminal.py 8.8.8.8    # 打开并立即查询
python ip_terminal.py --selftest # 命令行自检，不开窗口
```

也可以双击 `启动.vbs`（无控制台窗口）或 `启动.bat`。

### 配置 API Key

点窗口右下角「设置」填入 key，保存即生效。

免费 key 注册：<https://ipinfo.dkly.net/dashboard/register.php>

配置存在 `%APPDATA%\dkly-ip-terminal\config.json`，也可以手动写：

```json
{
  "api_key": "your-key-here",
  "topmost": true,
  "geometry": "470x400+2040+120"
}
```

## 两种模式的区别

| | 免 key | 带 key |
|---|---|---|
| IP 查询 | ✅ 基础字段 | ✅ 完整字段（货币、EU、公司类型、中继/威胁信号） |
| DNS 查询 | ✅ 可用 | ✅ 可用，走配额 |
| 批量查询 | ❌ | ✅ 最多 10 个/次 |
| 额度 | 免 key 端点限流 | 按月配额 + 每分钟限流 |

免 key 端点（`/json`、`/{ip}/json`、`/dns/{q}.json`）是平台公开接口，不需要 key。

## 窗口操作

| 操作 | 说明 |
|---|---|
| 拖动标题栏 | 移动窗口 |
| 📌 / 📍 | 切换置顶（双击标题也可） |
| — | 收起为标题条 |
| Esc | 收起 |
| ✕ | 退出 |
| 复制 | 把当前结果复制到剪贴板 |

## 构建

本地打包（需要 Python 3.9+ 和 PyInstaller）：

```bash
pip install pyinstaller
python build.py
```

产物在 `dist/dkly-ip-terminal.exe`。

推送到 main 或打 `v*` tag 时，GitHub Actions 会自动构建并（tag 时）发布到 Releases。

## 数据来源

全部数据来自 [dklyIPdatabase](https://ipinfo.dkly.net) —— 免费、非商业的 IP 地理位置 API。本项目只是它的本地终端外壳，与平台方无隶属关系。

## License

MIT
