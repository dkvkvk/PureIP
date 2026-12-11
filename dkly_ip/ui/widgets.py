import ctypes
import sys
import threading
import tkinter as tk
from pathlib import Path
from queue import Empty, Queue

from ..status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from ..win_tray import resolve_icon_path
from ..winapi import bind
from .theme import (ACCENT, BRAND_GRADIENT, CARD, DIM, GREEN, LINE, MUTED, RED,
                    STATUS_GRADIENTS, lerp_hex)


GWL_EXSTYLE = -20
WS_EX_APPWINDOW = 0x00040000
WS_EX_TOOLWINDOW = 0x00000080
SW_HIDE, SW_SHOW, SW_SHOWNA = 0, 5, 8
SWP_NOSIZE, SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE, SWP_FRAMECHANGED = 1, 2, 4, 16, 32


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


def context_menu(parent, palette):
    menu = getattr(parent, "_pureip_context_menu", None)
    if menu is None:
        menu = parent._pureip_context_menu = tk.Menu(parent, tearoff=0, bd=0)
    menu.delete(0, "end")
    menu.configure(bg=palette["card"], fg=palette["fg"], activebackground=palette["accent"],
                   activeforeground=palette["accent_fg"])
    return menu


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


def set_icon(window, level=None, pack=""):
    if sys.platform != "win32":
        return
    path = resolve_icon_path(level, pack=pack)
    if path:
        try:
            window.iconbitmap(path)
        except tk.TclError:
            pass


def resolve_asset_path(filename, pack="") -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    if pack:
        packed = base / "assets" / pack / filename
        if packed.is_file():
            return str(packed)
    path = base / "assets" / filename
    return str(path) if path.is_file() else ""


def _wrapper_handle(root, user32):
    from ctypes import wintypes

    child = root.winfo_id()
    get_ancestor = bind(user32, "GetAncestor", (wintypes.HWND, wintypes.UINT), wintypes.HWND)
    return get_ancestor(child, 2) or child  # GA_ROOT = 2


def set_taskbar_entry(root, visible, *, transparent_color=None, before_show=None):
    """Commit window style and pending layout before presenting the native window."""
    if sys.platform != "win32":
        if before_show is not None:
            before_show()
        return
    try:
        from ctypes import wintypes as wt

        user32 = ctypes.WinDLL("user32")
        hwnd = _wrapper_handle(root, user32)
        get_style = bind(user32, "GetWindowLongW", (wt.HWND, ctypes.c_int), wt.LONG)
        entry = WS_EX_APPWINDOW if visible else WS_EX_TOOLWINDOW
        taskbar_flags = WS_EX_APPWINDOW | WS_EX_TOOLWINDOW
        if transparent_color is None and get_style(hwnd, GWL_EXSTYLE) & taskbar_flags == entry:
            return

        set_style = bind(user32, "SetWindowLongW", (wt.HWND, ctypes.c_int, wt.LONG), wt.LONG)
        is_visible = bind(user32, "IsWindowVisible", (wt.HWND,), wt.BOOL)
        foreground = bind(user32, "GetForegroundWindow", (), wt.HWND)
        show = bind(user32, "ShowWindow", (wt.HWND, ctypes.c_int), wt.BOOL)
        set_pos = bind(user32, "SetWindowPos", (wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int,
                                              ctypes.c_int, ctypes.c_int, wt.UINT), wt.BOOL)
        was_visible = is_visible(hwnd)
        restore = SW_SHOW if was_visible and foreground() == hwnd else SW_SHOWNA
        # Explorer reads the old style when the window is hidden, then the new style when it reappears.
        if was_visible:
            show(hwnd, SW_HIDE)
        try:
            if transparent_color is not None:
                try:
                    root.attributes("-transparentcolor", transparent_color)
                except tk.TclError:
                    pass
            # Tk rewrites extended styles when enabling transparency.
            current = get_style(hwnd, GWL_EXSTYLE)
            style = (current & ~taskbar_flags) | entry
            set_style(hwnd, GWL_EXSTYLE, style)
            flags = SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
            set_pos(hwnd, None, 0, 0, 0, 0, flags)
            if before_show is not None:
                before_show()
        finally:
            if was_visible:
                show(hwnd, restore)
    except (OSError, tk.TclError):
        pass


def apply_window_shape(root, shape, width, height, radius=26):
    """在 Windows 上将顶层无边框窗口裁切为平滑圆角矩形或正圆（用于悬浮球）。"""
    if sys.platform != "win32":
        return False
    try:
        from ctypes import wintypes

        gdi32 = ctypes.WinDLL("gdi32")
        user32 = ctypes.WinDLL("user32")
        hwnd = _wrapper_handle(root, user32)
        if not hwnd:
            return False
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

    def __init__(self, parent, prefix="badge", bg=CARD, level=STATUS_IDLE, cursor="", pack=""):
        super().__init__(parent, bg=bg, bd=0, highlightthickness=0, cursor=cursor)
        self._prefix = prefix
        self._pack = pack or ""
        self._images = {}
        self.level = None
        self.set_level(level)

    def set_pack(self, pack=""):
        pack = pack or ""
        if pack != self._pack:
            self._pack = pack
            self.set_level(self.level)

    def _get_image(self, level):
        key = level if level in (STATUS_CLEAN, STATUS_WARN, STATUS_RISK, STATUS_BUSY) else STATUS_IDLE
        cache_key = (self._pack, key)
        if cache_key not in self._images:
            path = resolve_asset_path("%s_%s.png" % (self._prefix, key), pack=self._pack)
            if path:
                try:
                    self._images[cache_key] = tk.PhotoImage(master=self, file=path)
                except tk.TclError:
                    self._images[cache_key] = None
            else:
                self._images[cache_key] = None
        return self._images[cache_key]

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


class OrbitGauge(tk.Canvas):
    """Open Orbit 开放式渐变圆环风险分仪表（270° 开口圆环 + 检测态平滑旋转动效）。"""

    def __init__(self, parent, size=62, bg=CARD, palette=None):
        super().__init__(parent, width=size, height=size, bg=bg, bd=0, highlightthickness=0)
        self._size = size
        self._palette = palette or {}
        self._score = None
        self._level = STATUS_IDLE
        self._angle = 45
        self._spin_job = None
        self.bind("<Map>", lambda _event: self._start_spin(), add="+")
        self.bind("<Unmap>", lambda _event: self._stop_spin(), add="+")
        self.bind("<Destroy>", lambda _event: self._stop_spin(), add="+")
        self._draw()

    def set_palette(self, palette, bg=None):
        self._palette = palette or {}
        if bg is not None:
            self.configure(bg=bg)
        self._draw()

    def set_state(self, score, level=STATUS_IDLE):
        self._score = score
        self._level = level or STATUS_IDLE
        if self._level == STATUS_BUSY:
            self._draw()
            self._start_spin()
        else:
            self._stop_spin()
            self._draw()

    def _start_spin(self):
        if self._spin_job is not None or self._level != STATUS_BUSY or not self.winfo_ismapped():
            return
        self._tick_spin()

    def _stop_spin(self):
        if self._spin_job is not None:
            try:
                self.after_cancel(self._spin_job)
            except tk.TclError:
                pass
            self._spin_job = None

    def _tick_spin(self):
        self._spin_job = None
        if self._level != STATUS_BUSY or not self.winfo_ismapped():
            return
        self._angle = (self._angle - 24) % 360
        self._draw()
        self._spin_job = self.after(70, self._tick_spin)

    def _draw(self):
        self.delete("all")
        s = self._size
        pad = 6
        w = max(5, s // 11)
        p = self._palette
        track = p.get("line", LINE)
        fg = p.get("fg", "#F8FAFC")
        dim = p.get("dim", DIM)

        # 270° 开放式底轨（右侧 90° 开口，呼应 Open Orbit 品牌符号）
        self.create_arc(pad, pad, s - pad, s - pad, start=45, extent=270,
                        style="arc", outline=track, width=w)

        grads = p.get("status_gradients") or STATUS_GRADIENTS
        c1, c2 = grads.get(self._level, BRAND_GRADIENT)
        if self._level == STATUS_BUSY:
            segs = 10
            span = 110.0 / segs
            for i in range(segs):
                col = lerp_hex(c1, c2, i / max(1, segs - 1))
                self.create_arc(pad, pad, s - pad, s - pad,
                                start=self._angle + i * span, extent=span + 1.5,
                                style="arc", outline=col, width=w)
            self.create_text(s / 2, s / 2, text="…", fill=c1, font=("Consolas", 13, "bold"))
            return

        if self._score is not None:
            ratio = max(0.06, min(1.0, float(self._score) / 100.0))
            total_ext = 270.0 * ratio
            segs = max(6, int(total_ext / 14))
            step = total_ext / segs
            for i in range(segs):
                col = lerp_hex(c1, c2, i / max(1, segs - 1))
                self.create_arc(pad, pad, s - pad, s - pad,
                                start=45 + i * step, extent=step + 1.2,
                                style="arc", outline=col, width=w)
            if s >= 60:
                self.create_text(s / 2, s / 2 - 5, text="%d" % int(self._score),
                                 fill=fg, font=("Consolas", 13, "bold"))
                self.create_text(s / 2, s / 2 + 11, text="风险分",
                                 fill=dim, font=("Microsoft YaHei UI", 7))
            else:
                self.create_text(s / 2, s / 2, text="%d" % int(self._score),
                                 fill=fg, font=("Consolas", 12, "bold"))
        else:
            self.create_text(s / 2, s / 2, text="—", fill=dim, font=("Consolas", 12, "bold"))


def run_background(root, window, work, done, *, daemon=True, on_wait=None):
    """把线程的结果交给 Tk 主线程，窗口关闭后丢弃结果。"""
    results = Queue()
    poll_id = None
    if not hasattr(window, "_background_polls"):
        window._background_polls = set()

        def stop_on_destroy(event):
            if event.widget is window:
                for stop in tuple(window._background_polls):
                    stop()

        window.bind("<Destroy>", stop_on_destroy, add="+")
    pending = window._background_polls

    def run():
        try:
            results.put((work(), None))
        except Exception as exc:
            results.put((None, exc))

    def poll():
        nonlocal poll_id
        poll_id = None
        if not window.winfo_exists():
            stop_polling()
            return
        try:
            value, error = results.get_nowait()
        except Empty:
            poll_id = root.after(25, poll)
            if on_wait is not None:
                on_wait()
        else:
            pending.discard(stop_polling)
            done(value, error)

    def stop_polling():
        nonlocal poll_id
        pending.discard(stop_polling)
        if poll_id is not None:
            root.after_cancel(poll_id)
            poll_id = None

    pending.add(stop_polling)
    threading.Thread(target=run, daemon=daemon).start()
    poll_id = root.after(25, poll)
    return stop_polling
