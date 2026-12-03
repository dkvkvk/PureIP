# dkly IP Terminal

一个跑在本机的 **IP 地理位置 / DNS 查询小窗**，数据来自 [dklyIPdatabase](https://ipinfo.dkly.net)。

无边框、可拖动、默认置顶，像挂件一样停在桌面角落；输入 IP 或域名回车即可。

![screenshot](docs/screenshot.png)

## 特性

- **两种查询自动识别**：输入 IP → 地理位置卡；输入域名 → DNS 记录
- **批量查询**：点底部「批量」，一次查最多 10 个 IP，表格展示国家/城市/ASN/ISP/风险标记。支持换行、空格、逗号和分号分隔，非法输入会标红
- **查询历史**：点底部「历史」，最近 50 条一键重查，本机持久化
- **右键菜单**：结果区右键复制 IP / 复制位置 / 完整结果 / 浏览器打开
- **免 key 也能用**：支持 IP、DNS 和逐个批量查询。免费 API key 提供完整字段、DNS 额度和批量端点
- **匿名/风险标记**：VPN、代理、Tor、机房托管、中继、威胁、滥用，一眼看清
- **本地设置**：保存窗口位置与展开尺寸、置顶状态和 API key
- **零依赖**：纯 Python 标准库（tkinter + urllib），不需要 pip install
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

### 配置 API Key

点窗口右下角「设置」填入 key，可先点「测试」确认有效，保存后生效。清空再保存即可切换回免 key 模式。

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
| ✕ | 退出 |
| 复制 | 把当前结果复制到剪贴板 |

## 开发与测试

```text
ip_terminal.py             源码入口
dkly_ip/                   配置、HTTP、数据归一化、格式化和输入校验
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

GitHub Actions 先在 Python 3.8 和 3.12 上运行测试。推送到 `main` 时生成 Actions 构建产物。发布时，将 `dkly_ip/__init__.py` 中的版本号更新并提交，再推送匹配的标签，例如 `v1.1.0`。标签与版本匹配且构建通过后，exe 会上传到该标签的 Release。

历史版本见 [更新记录](CHANGELOG.md)。

## 数据来源

全部数据来自 [dklyIPdatabase](https://ipinfo.dkly.net) —— 免费、非商业的 IP 地理位置 API。本项目只是它的本地终端外壳，与平台方无隶属关系。

## License

MIT
