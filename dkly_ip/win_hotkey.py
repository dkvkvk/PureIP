"""在独立线程注册和接收 Windows 全局快捷键。"""

import ctypes
import sys
import threading

from .winapi import bind


SUPPORTED = sys.platform == "win32"
MODIFIERS = 0x0002 | 0x0001 | 0x4000  # MOD_CONTROL | MOD_ALT | MOD_NOREPEAT
VIRTUAL_KEY = ord("I")
HOTKEY_ID = 1
WM_HOTKEY = 0x0312
WM_QUIT = 0x0012


class _Point(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int32), ("y", ctypes.c_int32)]


class _Message(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint32),
        ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
        ("time", ctypes.c_uint32), ("pt", _Point), ("lPrivate", ctypes.c_uint32),
    ]


class _HotkeyAPI:
    def __init__(self):
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32")
        kernel32 = ctypes.WinDLL("kernel32")
        msg_ptr = ctypes.POINTER(_Message)
        msg_filter = (msg_ptr, wintypes.HWND, wintypes.UINT, wintypes.UINT)
        self.peek = bind(user32, "PeekMessageW", (*msg_filter, wintypes.UINT), wintypes.BOOL)
        self.get = bind(user32, "GetMessageW", msg_filter, wintypes.BOOL)
        self.register = bind(user32, "RegisterHotKey",
                             (wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT),
                             wintypes.BOOL)
        self.unregister = bind(user32, "UnregisterHotKey", (wintypes.HWND, ctypes.c_int),
                               wintypes.BOOL)
        self.post = bind(user32, "PostThreadMessageW",
                         (wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM),
                         wintypes.BOOL)
        self.thread_id = bind(kernel32, "GetCurrentThreadId", (), wintypes.DWORD)


class GlobalHotkey:
    def __init__(self, callback):
        self._callback = callback
        self._thread = None
        self._message_queue = None
        self._message_lock = threading.Lock()
        self._registered = False
        self._ready = threading.Event()
        self._stopping = threading.Event()

    def start(self) -> bool:
        """启动监听并报告注册结果。非 Windows 平台不创建线程。"""
        if not SUPPORTED:
            return True
        if not self.start_background():
            return False
        if self._ready.wait(1.0) and self.active:
            return True
        self.stop()
        return False

    @property
    def active(self):
        return self._registered and not self._stopping.is_set()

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
        self._thread = threading.Thread(target=self._run, name="dkly-hotkey", daemon=True)
        self._thread.start()
        return True

    def stop(self):
        thread = self._thread
        if thread is None:
            return
        self._stopping.set()
        with self._message_lock:
            if self._message_queue is not None:
                api, thread_id = self._message_queue
                api.post(thread_id, WM_QUIT, 0, 0)
        if thread is not threading.current_thread():
            thread.join(timeout=0.5)

    def _run(self):
        try:
            api = _HotkeyAPI()
        except (OSError, AttributeError):
            self._ready.set()
            return

        msg = _Message()
        # PeekMessageW 确保线程已建立消息队列，允许其他线程发送 WM_QUIT。
        api.peek(ctypes.byref(msg), None, 0, 0, 0)
        with self._message_lock:
            self._message_queue = (api, api.thread_id())
        try:
            if not self._stopping.is_set():
                self._registered = bool(api.register(None, HOTKEY_ID, MODIFIERS, VIRTUAL_KEY))
            self._ready.set()
            if self._registered:
                while not self._stopping.is_set() and api.get(ctypes.byref(msg), None, 0, 0) > 0:
                    if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
                        self._callback()
        finally:
            if self._registered:
                api.unregister(None, HOTKEY_ID)
            self._registered = False
            with self._message_lock:
                self._message_queue = None
            self._ready.set()
