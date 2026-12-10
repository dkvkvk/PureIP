"""Windows 系统托盘图标、动态状态切换、右键菜单与气泡提醒（纯标准库 ctypes）。"""

import ctypes
import os
import sys
import threading
from pathlib import Path
from queue import Empty, Full, Queue

from .status import STATUS_BUSY, STATUS_CLEAN, STATUS_IDLE, STATUS_RISK, STATUS_WARN
from .winapi import bind


SUPPORTED = sys.platform == "win32"

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_APP = 0x8000
WM_TRAY = WM_APP + 1
WM_TRAY_SYNC = WM_APP + 2

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010

NIIF_INFO = 0x00000001
NIIF_WARNING = 0x00000002
NIIF_ERROR = 0x00000003

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040
IDI_APPLICATION = 32512

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100

MENU_SHOW = 1001
MENU_CHECK = 1002
MENU_COPY = 1003
MENU_GUIDE = 1004
MENU_QUIT = 1005
MENU_WEB_GUARD = 1006
MENU_WEB_TOGGLE = 1007
MENU_WEB_TRUST = 1008
MENU_UPDATE = 1009

MENU_ACTIONS = {
    MENU_SHOW: "show",
    MENU_CHECK: "check_self",
    MENU_COPY: "copy_self",
    MENU_GUIDE: "guide",
    MENU_QUIT: "quit",
    MENU_WEB_GUARD: "web_guard",
    MENU_WEB_TOGGLE: "web_toggle",
    MENU_WEB_TRUST: "web_trust",
    MENU_UPDATE: "check_update",
}


def resolve_icon_path(level=None, pack="") -> str:
    """定位指定状态对应的 .ico 文件路径，不存在时回退到默认 icon.ico。"""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    names = {STATUS_CLEAN: "icon_clean.ico", STATUS_WARN: "icon_warn.ico",
             STATUS_RISK: "icon_risk.ico", STATUS_BUSY: "icon_busy.ico", STATUS_IDLE: "icon_idle.ico"}
    if pack == "carbon":
        themed = base / "assets" / pack / names.get(level, "icon_master.ico")
        if themed.is_file():
            return str(themed)
    name = names.get(level)
    if name:
        candidate = base / "assets" / name
        if candidate.is_file():
            return str(candidate)
    fallback = base / "icon.ico"
    return str(fallback) if fallback.is_file() else ""


class _Point(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int32), ("y", ctypes.c_int32)]


class _Msg(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint32),
        ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
        ("time", ctypes.c_uint32), ("pt", _Point), ("lPrivate", ctypes.c_uint32),
    ]


class _NotifyIconData(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("hWnd", ctypes.c_void_p),
        ("uID", ctypes.c_uint32),
        ("uFlags", ctypes.c_uint32),
        ("uCallbackMessage", ctypes.c_uint32),
        ("hIcon", ctypes.c_void_p),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", ctypes.c_uint32),
        ("dwStateMask", ctypes.c_uint32),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeout", ctypes.c_uint32),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", ctypes.c_uint32),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", ctypes.c_void_p),
    ]


def _make_wndclass_type():
    from ctypes import wintypes

    lresult = ctypes.c_ssize_t
    wndproc = ctypes.WINFUNCTYPE(
        lresult, wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t
    )

    class _WndClassEx(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", wndproc),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    return wndproc, _WndClassEx


class _TrayAPI:
    def __init__(self):
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        self.wndproc_type, self.wndclass_type = _make_wndclass_type()
        lresult = ctypes.c_ssize_t
        wparam = ctypes.c_size_t
        lparam = ctypes.c_ssize_t

        self.get_module = bind(kernel32, "GetModuleHandleW", (wintypes.LPCWSTR,), wintypes.HMODULE)
        self.register_class = bind(user32, "RegisterClassExW",
                                   (ctypes.POINTER(self.wndclass_type),), wintypes.ATOM)
        self.unregister_class = bind(user32, "UnregisterClassW",
                                     (wintypes.LPCWSTR, wintypes.HINSTANCE), wintypes.BOOL)
        self.create_window = bind(
            user32, "CreateWindowExW",
            (wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
             ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
             wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p),
            wintypes.HWND,
        )
        self.destroy_window = bind(user32, "DestroyWindow", (wintypes.HWND,), wintypes.BOOL)
        self.def_window_proc = bind(user32, "DefWindowProcW",
                                    (wintypes.HWND, wintypes.UINT, wparam, lparam), lresult)
        self.post_message = bind(user32, "PostMessageW",
                                 (wintypes.HWND, wintypes.UINT, wparam, lparam), wintypes.BOOL)
        self.post_quit = bind(user32, "PostQuitMessage", (ctypes.c_int,), None)
        self.get_message = bind(user32, "GetMessageW",
                                (ctypes.POINTER(_Msg), wintypes.HWND, wintypes.UINT, wintypes.UINT),
                                wintypes.BOOL)
        self.translate_message = bind(user32, "TranslateMessage",
                                      (ctypes.POINTER(_Msg),), wintypes.BOOL)
        self.dispatch_message = bind(user32, "DispatchMessageW",
                                     (ctypes.POINTER(_Msg),), lresult)
        self.register_message = bind(user32, "RegisterWindowMessageW",
                                     (wintypes.LPCWSTR,), wintypes.UINT)
        self.load_image = bind(user32, "LoadImageW",
                               (wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                ctypes.c_int, ctypes.c_int, wintypes.UINT),
                               wintypes.HANDLE)
        self.load_icon = bind(user32, "LoadIconW",
                              (wintypes.HINSTANCE, ctypes.c_void_p), wintypes.HICON)
        self.destroy_icon = bind(user32, "DestroyIcon", (wintypes.HICON,), wintypes.BOOL)
        self.create_menu = bind(user32, "CreatePopupMenu", (), wintypes.HMENU)
        self.append_menu = bind(user32, "AppendMenuW",
                                (wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR),
                                wintypes.BOOL)
        self.destroy_menu = bind(user32, "DestroyMenu", (wintypes.HMENU,), wintypes.BOOL)
        self.track_menu = bind(user32, "TrackPopupMenuEx",
                               (wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
                                wintypes.HWND, ctypes.c_void_p),
                               wintypes.BOOL)
        self.get_cursor_pos = bind(user32, "GetCursorPos",
                                   (ctypes.POINTER(_Point),), wintypes.BOOL)
        self.set_foreground = bind(user32, "SetForegroundWindow",
                                   (wintypes.HWND,), wintypes.BOOL)
        self.shell_notify = bind(shell32, "Shell_NotifyIconW",
                                 (wintypes.DWORD, ctypes.POINTER(_NotifyIconData)),
                                 wintypes.BOOL)


class SystemTray:
    """在独立 Win32 消息线程管理托盘图标，所有事件通过 Queue 交给 Tk 主线程。"""

    def __init__(self, on_action=None, icon_resolver=resolve_icon_path):
        self._on_action = on_action
        self._icon_resolver = icon_resolver
        self.actions = Queue(maxsize=32)
        self._pending = Queue(maxsize=32)
        self._thread = None
        self._hwnd = None
        self._api = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._started = False
        self._level = None
        self._pack = ""
        self._tooltip = "PureIP"
        self._web_guard_state = (True, False)
        self._icons = {}
        self._owned_icons = []
        self._taskbar_created = 0
        self._wndproc_ref = None

    @property
    def active(self) -> bool:
        return self._started and self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        if not self.start_background():
            return False
        if self.active:
            return True
        if self._ready.wait(2.0) and self.active:
            return True
        self.stop()
        return False

    @property
    def ready(self):
        return self._ready.is_set()

    def start_background(self):
        if not SUPPORTED:
            return False
        if self._thread is not None and self._thread.is_alive():
            return not self._stopping.is_set()
        self._ready.clear()
        self._stopping.clear()
        self._started = False
        self._thread = threading.Thread(target=self._run, name="dkly-tray", daemon=True)
        self._thread.start()
        return True

    def update(self, level, tooltip="PureIP"):
        """更新托盘状态图标与悬停文字（线程安全）。"""
        self._level = level
        self._tooltip = (tooltip or "PureIP")[:127]
        if not self.active:
            return
        self._submit(("update",))

    def set_icon_pack(self, pack=""):
        pack = "carbon" if pack == "carbon" else ""
        if self._pack != pack:
            self._pack = pack
            self.update(self._level, self._tooltip)

    def notify(self, title, message, level=STATUS_RISK):
        """弹出 Windows 托盘气泡通知（线程安全）。"""
        if not self.active:
            return
        self._submit(("notify", (title or "PureIP")[:63], (message or "")[:255], level))

    def _submit(self, item):
        try:
            self._pending.put_nowait(item)
        except Full:
            # Any pending item also publishes the latest icon and tooltip.
            return
        self._wake()

    def set_web_guard_state(self, enabled, can_trust):
        self._web_guard_state = (enabled, can_trust)

    def stop(self):
        thread = self._thread
        if thread is None:
            return
        self._stopping.set()
        with self._lock:
            api, hwnd = self._api, self._hwnd
        if api is not None and hwnd:
            api.post_message(hwnd, WM_CLOSE, 0, 0)
        if thread is not threading.current_thread():
            thread.join(timeout=1.0)
        self._started = False
        self._thread = None

    def _wake(self):
        with self._lock:
            api, hwnd = self._api, self._hwnd
        if api is not None and hwnd:
            api.post_message(hwnd, WM_TRAY_SYNC, 0, 0)

    def _emit(self, action):
        try:
            self.actions.put_nowait(action)
        except Full:
            pass
        if self._on_action is not None:
            try:
                self._on_action(action)
            except Exception:
                pass

    def _load_icon(self, api, level):
        pack = self._pack
        key = (pack, level)
        if key in self._icons:
            return self._icons[key]
        path = self._icon_resolver(level, pack=pack) if self._icon_resolver else ""
        hicon = None
        if path and os.path.isfile(path):
            hicon = api.load_image(None, path, IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
            if hicon:
                self._owned_icons.append(hicon)
        if not hicon:
            hicon = api.load_icon(None, ctypes.c_void_p(IDI_APPLICATION))
        self._icons[key] = hicon
        return hicon

    def _make_nid(self, api, hwnd, flags):
        nid = _NotifyIconData()
        nid.cbSize = ctypes.sizeof(_NotifyIconData)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = self._load_icon(api, self._level)
        nid.szTip = self._tooltip[:127]
        return nid

    def _add_icon(self, api, hwnd):
        nid = self._make_nid(api, hwnd, NIF_MESSAGE | NIF_ICON | NIF_TIP)
        return bool(api.shell_notify(NIM_ADD, ctypes.byref(nid)))

    def _apply_pending(self, api, hwnd):
        while True:
            try:
                item = self._pending.get_nowait()
            except Empty:
                break
            kind = item[0]
            if kind == "update":
                nid = self._make_nid(api, hwnd, NIF_ICON | NIF_TIP)
                api.shell_notify(NIM_MODIFY, ctypes.byref(nid))
            elif kind == "notify":
                _, title, message, level = item
                nid = self._make_nid(api, hwnd, NIF_ICON | NIF_TIP | NIF_INFO)
                nid.szInfoTitle = title
                nid.szInfo = message
                nid.dwInfoFlags = (NIIF_ERROR if level == STATUS_RISK
                                   else NIIF_WARNING if level == STATUS_WARN else NIIF_INFO)
                api.shell_notify(NIM_MODIFY, ctypes.byref(nid))

    def _show_menu(self, api, hwnd):
        menu = api.create_menu()
        if not menu:
            return
        try:
            api.append_menu(menu, MF_STRING, MENU_SHOW, "显示窗口")
            api.append_menu(menu, MF_STRING, MENU_CHECK, "立即检测本机 IP")
            api.append_menu(menu, MF_STRING, MENU_COPY, "复制本机 IP")
            api.append_menu(menu, MF_STRING, MENU_GUIDE, "新手引导")
            enabled, can_trust = self._web_guard_state
            api.append_menu(menu, MF_SEPARATOR, 0, None)
            api.append_menu(menu, MF_STRING, MENU_WEB_GUARD, "网页护盾状态")
            api.append_menu(menu, MF_STRING, MENU_WEB_TOGGLE, "网页护盾：%s" % ("暂停" if enabled else "开启"))
            if can_trust:
                api.append_menu(menu, MF_STRING, MENU_WEB_TRUST, "信任上次预警域名")
            api.append_menu(menu, MF_STRING, MENU_UPDATE, "检查更新")
            api.append_menu(menu, MF_SEPARATOR, 0, None)
            api.append_menu(menu, MF_STRING, MENU_QUIT, "退出")
            pt = _Point()
            api.get_cursor_pos(ctypes.byref(pt))
            api.set_foreground(hwnd)
            cmd = api.track_menu(menu, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                                 pt.x, pt.y, hwnd, None)
            action = MENU_ACTIONS.get(cmd)
            if action:
                self._emit(action)
        finally:
            api.destroy_menu(menu)

    def _run(self):
        try:
            api = _TrayAPI()
        except (OSError, AttributeError):
            self._ready.set()
            return

        hinst = api.get_module(None)
        class_name = "dkly_ip_tray_%d_%d" % (os.getpid(), id(self))
        self._taskbar_created = api.register_message("TaskbarCreated")

        def wndproc(hwnd, msg, wparam, lparam):
            if msg == WM_TRAY:
                event = lparam & 0xFFFF
                if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._emit("show")
                elif event == WM_RBUTTONUP:
                    self._show_menu(api, hwnd)
                return 0
            if msg == WM_TRAY_SYNC:
                self._apply_pending(api, hwnd)
                return 0
            if self._taskbar_created and msg == self._taskbar_created:
                self._add_icon(api, hwnd)
                return 0
            if msg == WM_CLOSE:
                api.destroy_window(hwnd)
                return 0
            if msg == WM_DESTROY:
                api.post_quit(0)
                return 0
            return api.def_window_proc(hwnd, msg, wparam, lparam)

        self._wndproc_ref = api.wndproc_type(wndproc)
        wc = api.wndclass_type()
        wc.cbSize = ctypes.sizeof(wc)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = class_name

        atom = api.register_class(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        hwnd = api.create_window(0, class_name, "dkly-tray", 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            api.unregister_class(class_name, hinst)
            self._ready.set()
            return

        added = False
        try:
            with self._lock:
                self._api = api
                self._hwnd = hwnd
            if self._stopping.is_set():
                self._ready.set()
                api.destroy_window(hwnd)
                return
            added = self._add_icon(api, hwnd)
            self._started = added
            self._ready.set()
            if not added:
                api.destroy_window(hwnd)
                return

            msg = _Msg()
            while api.get_message(ctypes.byref(msg), None, 0, 0) > 0:
                api.translate_message(ctypes.byref(msg))
                api.dispatch_message(ctypes.byref(msg))
        finally:
            if added:
                nid = _NotifyIconData()
                nid.cbSize = ctypes.sizeof(_NotifyIconData)
                nid.hWnd = hwnd
                nid.uID = 1
                api.shell_notify(NIM_DELETE, ctypes.byref(nid))
            for hicon in self._owned_icons:
                api.destroy_icon(hicon)
            self._owned_icons.clear()
            self._icons.clear()
            with self._lock:
                self._hwnd = None
                self._api = None
            api.unregister_class(class_name, hinst)
            self._wndproc_ref = None
            self._started = False
            self._ready.set()
