import sys
import threading
import tkinter as tk
from queue import Empty, Queue

from ..status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..win_tray import resolve_icon_path
from .theme import ACCENT, CARD, DIM, GREEN, LINE, RED


def button(parent, text, command, *, bg, fg, font, padx=12, pady=5):
    return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                     activebackground=bg, activeforeground=fg, disabledforeground=fg,
                     font=font, padx=padx, pady=pady, bd=0, relief="flat",
                     highlightthickness=0, cursor="hand2")


def card(parent):
    frame = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
    frame.pack(fill="both", expand=True, padx=16)
    return frame


def set_icon(window, level=None):
    if sys.platform != "win32":
        return
    path = resolve_icon_path(level)
    if path:
        try:
            window.iconbitmap(path)
        except tk.TclError:
            pass


class StatusBadge(tk.Canvas):
    """矢量状态徽标：绿对勾（纯净）、黄感叹号（机房/注意）、红感叹号（风险/异常）、灰点（空闲）。"""

    def __init__(self, parent, size=16, bg=CARD, level=STATUS_IDLE):
        super().__init__(parent, width=size, height=size, bg=bg,
                         bd=0, highlightthickness=0)
        self._size = size
        self.level = None
        self.set_level(level)

    def set_level(self, level):
        level = level or STATUS_IDLE
        if level == self.level:
            return
        self.level = level
        self.delete("all")
        s = self._size
        pad = max(1, s * 0.08)

        if level == STATUS_CLEAN:
            self.create_oval(pad, pad, s - pad, s - pad, fill=GREEN, outline="")
            lw = max(1.6, s * 0.12)
            self.create_line(
                s * 0.27, s * 0.52,
                s * 0.43, s * 0.68,
                s * 0.74, s * 0.34,
                fill="#ffffff", width=lw, capstyle="round", joinstyle="round",
            )
        elif level == STATUS_WARN:
            self.create_oval(pad, pad, s - pad, s - pad, fill=ACCENT, outline="")
            lw = max(1.6, s * 0.13)
            self.create_line(s * 0.5, s * 0.26, s * 0.5, s * 0.56,
                             fill="#1a1200", width=lw, capstyle="round")
            r = max(1.0, s * 0.075)
            cy = s * 0.73
            self.create_oval(s * 0.5 - r, cy - r, s * 0.5 + r, cy + r,
                             fill="#1a1200", outline="")
        elif level == STATUS_RISK:
            self.create_oval(pad, pad, s - pad, s - pad, fill=RED, outline="")
            lw = max(1.8, s * 0.14)
            self.create_line(s * 0.5, s * 0.24, s * 0.5, s * 0.56,
                             fill="#ffffff", width=lw, capstyle="round")
            r = max(1.1, s * 0.08)
            cy = s * 0.74
            self.create_oval(s * 0.5 - r, cy - r, s * 0.5 + r, cy + r,
                             fill="#ffffff", outline="")
        elif level == STATUS_BUSY:
            r = max(3.0, s * 0.32)
            c = s * 0.5
            self.create_oval(c - r, c - r, c + r, c + r, fill=ACCENT, outline="")
        else:
            r = max(3.0, s * 0.28)
            c = s * 0.5
            self.create_oval(c - r, c - r, c + r, c + r, fill=DIM, outline="")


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
