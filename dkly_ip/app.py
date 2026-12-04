import os
import time
import tkinter as tk

from . import __version__
from .config import config_dir
from .selftest import selftest
from .ui.main_window import App
from .winapi import bind


MAX_LOG_BYTES = 256 * 1024


def enable_dpi_awareness():
    if os.name != "nt":
        return
    try:
        from ctypes import c_int, c_long, windll, wintypes
        try:
            bind(windll.shcore, "SetProcessDpiAwareness", (c_int,), c_long)(1)
        except Exception:
            bind(windll.user32, "SetProcessDPIAware", (), wintypes.BOOL)()
    except Exception:
        pass


def main(argv):
    if "--selftest" in argv:
        idx = argv.index("--selftest")
        return selftest(argv[idx + 1:] or ["", "8.8.8.8", "1.1.1.1", "github.com"])
    if "--version" in argv:
        print(__version__)
        return 0
    enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    if "--help-window" in argv:
        root.after(200, app.open_help)
    if "--bulk" in argv:
        root.after(200, app.open_bulk)
    if "--history" in argv:
        root.after(200, app.open_history)
    if len(argv) > 1 and argv[1] and not argv[1].startswith("-"):
        app.entry.insert(0, argv[1])
        root.after(200, app.run_query)
    root.mainloop()
    return 0


def _fatal_hook(exc_type, exc, tb):
    import traceback
    try:
        path = os.path.join(config_dir(), "error.log")
        os.makedirs(config_dir(), exist_ok=True)
        if os.path.exists(path) and os.path.getsize(path) >= MAX_LOG_BYTES:
            os.replace(path, path + ".1")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n--- %s ---\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            traceback.print_exception(exc_type, exc, tb, file=fh)
    except Exception:
        pass
    raise SystemExit(1)
