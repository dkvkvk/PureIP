#!/usr/bin/env python3
"""启动 dkly IP Terminal。"""

import sys

from dkly_ip.app import _fatal_hook, main


if __name__ == "__main__":
    sys.excepthook = _fatal_hook
    sys.exit(main(sys.argv))
