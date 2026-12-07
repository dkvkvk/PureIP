#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地构建：把 ip_terminal.py 打成单文件 exe。"""

import argparse
import os
import subprocess
import sys

from dkly_ip import __version__

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "dkly-ip-terminal"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-test", action="store_true", help="跳过构建前的单元测试")
    options = parser.parse_args()
    if not options.no_test:
        subprocess.check_call([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=HERE)

    icon = os.path.join(HERE, "icon.ico")
    assets = os.path.join(HERE, "assets")
    status_icons = [os.path.join(assets, name)
                    for name in ("icon_clean.ico", "icon_warn.ico", "icon_risk.ico")]
    if not os.path.exists(icon) or not all(os.path.exists(p) for p in status_icons):
        subprocess.check_call([sys.executable, "gen_icon.py"], cwd=HERE)
    # 用相对路径给脚本（避开含中文的绝对路径），图标用绝对路径（PyInstaller 需要）。
    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", NAME,
        "--icon", icon,
        "--add-data", os.pathsep.join((icon, ".")),
        "--add-data", os.pathsep.join((assets, "assets")),
        "--distpath", "dist",
        "--workpath", "build",
        "--specpath", "build",
        "ip_terminal.py",
    ]
    subprocess.check_call(args, cwd=HERE)
    exe = os.path.join(HERE, "dist", NAME + (".exe" if os.name == "nt" else ""))
    print("built:", NAME, __version__, exe, os.path.getsize(exe), "bytes")


if __name__ == "__main__":
    main()
