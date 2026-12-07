import sys
import threading
import tkinter as tk
from queue import Empty, Queue

from ..status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..win_tray import resolve_icon_path
from .theme import ACCENT, CARD, CARD2, DIM, GREEN, LINE, MUTED, RED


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


class StatusDot(tk.Label):
    """标题栏紧凑状态灯（纯字体渲染，无 Canvas 锯齿）。"""

    _COLORS = {
        STATUS_CLEAN: GREEN,
        STATUS_WARN: ACCENT,
        STATUS_RISK: RED,
        STATUS_BUSY: ACCENT,
        STATUS_IDLE: DIM,
    }

    def __init__(self, parent, bg=CARD, font=None, level=STATUS_IDLE):
        super().__init__(parent, text="●", bg=bg, fg=DIM, font=font)
        self.level = None
        self.set_level(level)

    def set_level(self, level):
        level = level or STATUS_IDLE
        self.level = level
        self.configure(fg=self._COLORS.get(level, DIM))


class StatusPill(tk.Label):
    """卡片右上角高对比度状态徽章：绿底 ✓ / 黄底 ! / 红底 !，清晰无锯齿。"""

    _STYLES = {
        STATUS_CLEAN: (GREEN, "#ffffff", "✓ 出口纯净"),
        STATUS_WARN: (ACCENT, "#1a1200", "! 机房注意"),
        STATUS_RISK: (RED, "#ffffff", "! 存在风险"),
        STATUS_BUSY: (CARD2, ACCENT, "… 检测中"),
        STATUS_IDLE: (CARD2, MUTED, "· 待检测"),
    }

    def __init__(self, parent, font=None, level=STATUS_IDLE):
        super().__init__(parent, text="", bg=CARD2, fg=MUTED, font=font, padx=9, pady=3)
        self.level = None
        self.set_level(level)

    def set_level(self, level, label=None):
        level = level or STATUS_IDLE
        self.level = level
        bg, fg, default_text = self._STYLES.get(level, self._STYLES[STATUS_IDLE])
        self.configure(bg=bg, fg=fg, text=label if label is not None else default_text)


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
