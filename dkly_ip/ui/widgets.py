import sys
import threading
import tkinter as tk
from pathlib import Path
from queue import Empty, Queue

from .theme import CARD, LINE


def button(parent, text, command, *, bg, fg, font, padx=12, pady=5):
    return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                     activebackground=bg, activeforeground=fg, disabledforeground=fg,
                     font=font, padx=padx, pady=pady, bd=0, relief="flat",
                     highlightthickness=0, cursor="hand2")


def card(parent):
    frame = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    frame.pack(fill="both", expand=True, padx=16)
    return frame


def set_icon(window):
    if sys.platform != "win32":
        return
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    icon = base / "icon.ico"
    if icon.is_file():
        try:
            window.iconbitmap(str(icon))
        except tk.TclError:
            pass


def run_background(root, window, work, done):
    """把线程的结果交给 Tk 主线程，窗口关闭后丢弃结果。"""
    results = Queue()

    def run():
        try:
            results.put((work(), None))
        except Exception as exc:
            results.put((None, exc))

    def poll():
        if not window.winfo_exists():
            return
        try:
            value, error = results.get_nowait()
        except Empty:
            root.after(25, poll)
        else:
            done(value, error)

    threading.Thread(target=run, daemon=True).start()
    root.after(25, poll)
