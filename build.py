#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地构建：把 ip_terminal.py 打成单文件 exe。"""

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "dkly-ip-terminal"


def main():
    if not os.path.exists(os.path.join(HERE, "icon.ico")):
        subprocess.check_call([sys.executable, os.path.join(HERE, "gen_icon.py")])
    # 用相对路径给脚本（避开含中文的绝对路径），图标用绝对路径（PyInstaller 需要）。
    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", NAME,
        "--icon", os.path.join(HERE, "icon.ico"),
        "--distpath", "dist",
        "--workpath", "build",
        "--specpath", "build",
        "ip_terminal.py",
    ]
    subprocess.check_call(args, cwd=HERE)
    exe = os.path.join(HERE, "dist", NAME + (".exe" if os.name == "nt" else ""))
    size = os.path.getsize(exe) if os.path.exists(exe) else "MISSING"
    print("built:", exe, size, "bytes")


if __name__ == "__main__":
    main()
