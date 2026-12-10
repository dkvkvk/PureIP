import ctypes
import sys
import threading
import tkinter as tk
from pathlib import Path
from queue import Empty, Queue

from ..status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..win_tray import resolve_icon_path
from ..winapi import bind
from .theme import ACCENT, CARD, CARD2, DIM, GREEN, LINE, MUTED, RED


def button(parent, text, command, *, bg, fg, font, padx=12, pady=5,
           disabled_fg=None, hover_bg=None):
    btn = tk.Button(
        parent, text=text, command=command, bg=bg, fg=fg,
        activebackground=hover_bg or bg, activeforeground=fg,
        disabledforeground=disabled_fg or DIM,
        font=font, padx=padx, pady=pady, bd=0, relief="flat",
        highlightthickness=0, cursor="hand2",
    )
    if hover_bg:
        btn.bind("<Enter>", lambda e: btn.configure(bg=hover_bg) if str(btn.cget("state")) == "normal" else None)
        btn.bind("<Leave>", lambda e: btn.configure(bg=bg))
    return btn


def make_scrollable(parent, bg):
    """创建自适应宽度的平滑垂直滚动容器，返回 (outer, canvas, inner)。"""
    outer = tk.Frame(parent, bg=bg)
    canvas = tk.Canvas(outer, bg=bg, highlightthickness=0, bd=0)
    scrollbar = tk.Scrollbar(outer, orient="vertical", command=canvas.yview, width=10)
    scrollbar.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    canvas.configure(yscrollcommand=scrollbar.set)
    inner = tk.Frame(canvas, bg=bg)
    win_id = canvas.create_window(0, 0, window=inner, anchor="nw")
    inner.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win_id, width=e.width))

    def _on_wheel(event):
        if canvas.winfo_exists() and canvas.winfo_ismapped():
            canvas.yview_scroll(-event.delta // 120, "units")

    canvas.bind("<Enter>", lambda _: canvas.bind_all("<MouseWheel>", _on_wheel))
    canvas.bind("<Leave>", lambda _: canvas.unbind_all("<MouseWheel>"))
    return outer, canvas, inner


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


def resolve_asset_path(filename) -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    path = base / "assets" / filename
    return str(path) if path.is_file() else ""


def apply_window_shape(root, shape, width, height, radius=26):
    """在 Windows 上将顶层无边框窗口裁切为平滑圆角矩形或正圆（用于悬浮球）。"""
    if sys.platform != "win32":
        return False
    try:
        from ctypes import wintypes

        root.update_idletasks()
        child = root.winfo_id()
        if not child:
            return False
        gdi32 = ctypes.WinDLL("gdi32")
        user32 = ctypes.WinDLL("user32")
        get_ancestor = bind(user32, "GetAncestor", (wintypes.HWND, wintypes.UINT), wintypes.HWND)
        hwnd = get_ancestor(child, 2) or child  # GA_ROOT = 2
        set_rgn = bind(user32, "SetWindowRgn",
                       (wintypes.HWND, wintypes.HRGN, wintypes.BOOL), ctypes.c_int)
        delete_obj = bind(gdi32, "DeleteObject", (ctypes.c_void_p,), wintypes.BOOL)
        if shape == "circle":
            inset = max(4, int(min(width, height) * 0.07))
            create_ellipse = bind(
                gdi32, "CreateEllipticRgn",
                (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int),
                wintypes.HRGN,
            )
            rgn = create_ellipse(inset, inset, int(width) - inset + 1, int(height) - inset + 1)
        elif shape == "round":
            create_round = bind(
                gdi32, "CreateRoundRectRgn",
                (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                 ctypes.c_int, ctypes.c_int),
                wintypes.HRGN,
            )
            rgn = create_round(0, 0, int(width) + 1, int(height) + 1,
                               int(radius), int(radius))
        else:
            return bool(set_rgn(hwnd, None, True))
        if not rgn:
            return False
        if not set_rgn(hwnd, rgn, True):
            delete_obj(rgn)
            return False
        return True
    except Exception:
        return False


class StatusDot(tk.Label):
    """标题栏紧凑状态灯（纯字体渲染，无锯齿）。"""

    def __init__(self, parent, bg=CARD, font=None, level=STATUS_IDLE, palette=None):
        super().__init__(parent, text="●", bg=bg, fg=DIM, font=font)
        self._palette = palette
        self.level = None
        self.set_level(level)

    def set_palette(self, palette, bg=None):
        self._palette = palette
        if bg is not None:
            self.configure(bg=bg)
        self.set_level(self.level)

    def set_level(self, level):
        level = level or STATUS_IDLE
        self.level = level
        p = self._palette
        if p:
            colors = {
                STATUS_CLEAN: p["green"],
                STATUS_WARN: p["warn"],
                STATUS_RISK: p["red"],
                STATUS_BUSY: p["accent"],
                STATUS_IDLE: p["dim"],
            }
        else:
            colors = {
                STATUS_CLEAN: GREEN,
                STATUS_WARN: ACCENT,
                STATUS_RISK: RED,
                STATUS_BUSY: ACCENT,
                STATUS_IDLE: DIM,
            }
        self.configure(fg=colors.get(level, DIM))


class CircleIcon(tk.Label):
    """基于 4x 超采样 PNG 的圆形状态图标（用于卡片大圆标和 58px 圆形悬浮球）。"""

    def __init__(self, parent, prefix="badge", bg=CARD, level=STATUS_IDLE, cursor=""):
        super().__init__(parent, bg=bg, bd=0, highlightthickness=0, cursor=cursor)
        self._prefix = prefix
        self._images = {}
        self.level = None
        self.set_level(level)

    def _get_image(self, level):
        key = level if level in (STATUS_CLEAN, STATUS_WARN, STATUS_RISK) else STATUS_IDLE
        if key not in self._images:
            path = resolve_asset_path("%s_%s.png" % (self._prefix, key))
            if path:
                try:
                    self._images[key] = tk.PhotoImage(master=self, file=path)
                except tk.TclError:
                    self._images[key] = None
            else:
                self._images[key] = None
        return self._images[key]

    def set_level(self, level):
        level = level or STATUS_IDLE
        self.level = level
        img = self._get_image(level)
        if img is not None:
            self.configure(image=img, text="")
        else:
            sym = {STATUS_CLEAN: "✓", STATUS_WARN: "!", STATUS_RISK: "!",
                   STATUS_BUSY: "…"}.get(level, "●")
            fg = {STATUS_CLEAN: GREEN, STATUS_WARN: ACCENT, STATUS_RISK: RED,
                  STATUS_BUSY: ACCENT}.get(level, MUTED)
            self.configure(image="", text=sym, fg=fg)


def run_background(root, window, work, done, *, daemon=True):
    """把线程的结果交给 Tk 主线程，窗口关闭后丢弃结果。"""
    results = Queue()
    poll_id = None

    def run():
        try:
            results.put((work(), None))
        except Exception as exc:
            results.put((None, exc))

    def poll():
        nonlocal poll_id
        poll_id = None
        if not window.winfo_exists():
            return
        try:
            value, error = results.get_nowait()
        except Empty:
            poll_id = root.after(25, poll)
        else:
            done(value, error)

    def stop_polling():
        nonlocal poll_id
        if poll_id is not None:
            root.after_cancel(poll_id)
            poll_id = None

    threading.Thread(target=run, daemon=daemon).start()
    poll_id = root.after(25, poll)
    return stop_polling
