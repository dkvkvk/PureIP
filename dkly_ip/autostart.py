"""Windows 开机自启动管理（HKCU Run 注册表，纯标准库 winreg，支持开机静默最小化到托盘）。"""

import os
import sys


SUPPORTED = sys.platform == "win32"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "PureIP"
MINIMIZED_FLAG = "--minimized"


def launch_command(minimized: bool = False) -> str:
    """生成写入注册表的启动命令（打包 exe 直接执行，源码用 pythonw）。"""
    if getattr(sys, "frozen", False):
        cmd = '"%s"' % sys.executable
    else:
        script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ip_terminal.py"))
        exe = sys.executable
        if exe.lower().endswith("python.exe"):
            candidate = exe[:-10] + "pythonw.exe"
            if os.path.isfile(candidate):
                exe = candidate
        cmd = '"%s" "%s"' % (exe, script)
    if minimized:
        cmd += " " + MINIMIZED_FLAG
    return cmd


def _read_autostart_command() -> str:
    if not SUPPORTED:
        return ""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, VALUE_NAME)
            return str(value or "")
    except OSError:
        return ""


def is_autostart_enabled() -> bool:
    return bool(_read_autostart_command())


def is_autostart_minimized() -> bool:
    cmd = _read_autostart_command()
    return bool(cmd and MINIMIZED_FLAG in cmd.split())


def set_autostart(enabled: bool, *, minimized: bool = False) -> bool:
    if not SUPPORTED:
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ,
                                  launch_command(minimized=minimized))
            else:
                try:
                    winreg.DeleteValue(key, VALUE_NAME)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False
