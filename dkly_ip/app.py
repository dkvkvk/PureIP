import os
import threading
import time
import tkinter as tk
from queue import Empty

from . import __version__
from .config import config_dir
from .instance import Instance
from .selftest import selftest
from .ui.main_window import App
from .updater import cleanup_update_backups, running_executable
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
    instance = Instance(config_dir())
    if not instance.start(argv[1:]):
        return 0
    try:
        enable_dpi_awareness()
        root = tk.Tk()
        if "--minimized" in argv[1:] or "--tray" in argv[1:]:
            root.withdraw()
        app = App(root)
        executable = running_executable()
        if executable:
            threading.Thread(target=cleanup_update_backups, args=(executable,), daemon=True).start()

        def poll_launches():
            try:
                args = instance.requests.get_nowait()
            except Empty:
                pass
            else:
                app.handle_launch(args, activate=True)
            root.after(50, poll_launches)

        root.after(200, lambda: app.handle_launch(argv[1:], initial=True))
        root.after(200, poll_launches)
        root.mainloop()
    finally:
        instance.close()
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
