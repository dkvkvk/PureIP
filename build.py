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
    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", NAME,
        "--icon", os.path.join(HERE, "icon.ico"),
        "--distpath", os.path.join(HERE, "dist"),
        "--workpath", os.path.join(HERE, "build"),
        "--specpath", os.path.join(HERE, "build"),
        os.path.join(HERE, "ip_terminal.py"),
    ]
    subprocess.check_call(args, cwd=HERE)
    exe = os.path.join(HERE, "dist", NAME + (".exe" if os.name == "nt" else ""))
    print("built:", exe, os.path.getsize(exe), "bytes" if os.path.exists(exe) else "MISSING")


if __name__ == "__main__":
    main()
