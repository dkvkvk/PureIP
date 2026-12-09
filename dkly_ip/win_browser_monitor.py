"""只读、前台限定的 Windows 浏览器地址栏监测。"""

import ctypes
import ntpath
import sys
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import suppress
from queue import Empty, Full, Queue

from .status import STATUS_RISK, STATUS_WARN
from .web_guard import analyze_url, ignored_host, is_whitelisted, parse_url, whitelist_domains


SUPPORTED = sys.platform == "win32"
BROWSERS = frozenset((
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "vivaldi.exe", "opera.exe",
    "opera_gx.exe", "tabbit.exe", "360chrome.exe", "360se.exe", "qqbrowser.exe", "quark.exe", "arc.exe",
    "chromium.exe", "waterfox.exe", "librewolf.exe", "zen.exe",
))
ADDRESS_IDS = frozenset((
    "omnibox", "urlbar", "urlbar-input", "addressedit", "address-edit", "addressbar",
    "address-bar", "addressfield", "locationbar", "location-bar",
))
ADDRESS_NAMES = frozenset((
    "address and search bar", "address bar", "search or enter address", "search or enter a url",
    "search or enter web address", "search google or type a url", "search or type a url",
    "search with google or enter address", "search with bing or enter address",
    "地址栏", "地址和搜索栏", "地址与搜索栏", "搜尋或輸入網址", "搜尋或輸入地址",
    "搜索或输入网址", "搜索或输入地址", "網址列", "網址及搜尋列",
))

# IUIAutomation2, IUIAutomationElement and IUIAutomationTreeWalker SDK vtable slots.
_ELEMENT_FROM_HANDLE = 6
_CONTROL_VIEW_WALKER = 14
_CONNECTION_TIMEOUT = 61
_TRANSACTION_TIMEOUT = 63
_FIRST_CHILD = 4
_NEXT_SIBLING = 6
_CURRENT_CONTROL_TYPE = 21
_CURRENT_NAME = 23
_CURRENT_FOCUS = 26
_CURRENT_AUTOMATION_ID = 29
_CURRENT_PATTERN_AS = 14
_VALUE_PATTERN = 10002
_CURRENT_VALUE = 4
_EDIT = 50004
_DOCUMENT = 50030
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PTR = ctypes.c_void_p
_OUT_PTR = ctypes.POINTER(_PTR)
_DWORD = ctypes.c_uint32
_BOOL = ctypes.c_int32


def is_browser(process_name):
    return isinstance(process_name, str) and ntpath.basename(process_name).lower() in BROWSERS


def monitor_target(value, whitelist=()):
    """返回地址栏中的公网网址及其协议是否由浏览器明确提供。"""
    if not isinstance(value, str):
        return None
    value = value.strip()
    explicit = value.lower().startswith(("http://", "https://"))
    if not explicit:
        # 浏览器可能隐藏协议。跳过带其他协议的内容和搜索词。
        if not value or any(char.isspace() for char in value) or "://" in value:
            return None
        value = "https://" + value
    target = parse_url(value)
    if target is None or ignored_host(target.host) or is_whitelisted(target.host, whitelist):
        return None
    return value, explicit


def _com(interface, slot, result, *types):
    address = ctypes.cast(interface, ctypes.POINTER(ctypes.POINTER(_PTR)))[0][slot]
    return ctypes.WINFUNCTYPE(result, _PTR, *types)(address)


def _check_hresult(value):
    if value < 0:
        raise OSError("UI Automation failed (0x%08x)" % (value & 0xFFFFFFFF))


def _guid(text):
    return (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(text).bytes_le)


def _release(interface):
    if interface:
        _com(interface, 2, ctypes.c_ulong)(interface)


def _output(interface, slot, *inputs):
    pointer = _PTR()
    types, values = zip(*inputs) if inputs else ((), ())
    result = _com(interface, slot, ctypes.c_long, *types, _OUT_PTR)(interface, *values, ctypes.byref(pointer))
    if result < 0:
        _release(pointer)
        _check_hresult(result)
    return pointer


class _WindowsBrowser:
    """一个 MTA 工作线程拥有所有 UI Automation COM 指针。"""

    def __init__(self):
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.ole = ctypes.WinDLL("ole32")
        self.automation = ctypes.WinDLL("oleaut32")
        self.user.GetForegroundWindow.restype = _PTR
        self.user.GetWindowThreadProcessId.argtypes = (_PTR, ctypes.POINTER(_DWORD))
        self.user.GetWindowTextW.argtypes = (_PTR, ctypes.c_wchar_p, ctypes.c_int)
        self.kernel.OpenProcess.argtypes = (_DWORD, _BOOL, _DWORD)
        self.kernel.OpenProcess.restype = _PTR
        self.kernel.QueryFullProcessImageNameW.argtypes = (
            _PTR, _DWORD, ctypes.c_wchar_p, ctypes.POINTER(_DWORD),
        )
        self.kernel.CloseHandle.argtypes = (_PTR,)
        self.ole.CoInitializeEx.argtypes = (_PTR, _DWORD)
        self.ole.CoInitializeEx.restype = ctypes.c_long
        self.ole.CoCreateInstance.argtypes = (_PTR, _PTR, _DWORD, _PTR, _OUT_PTR)
        self.ole.CoCreateInstance.restype = ctypes.c_long
        self.automation.SysFreeString.argtypes = (_PTR,)
        self.automation.SysFreeString.restype = None
        self.client = _PTR()
        self.value_iid = _guid("a94cd8b1-0844-4cd6-9d2d-640537ab39e9")

    def __enter__(self):
        _check_hresult(self.ole.CoInitializeEx(None, 0))
        try:
            clsid = _guid("e22ad333-b25f-460c-83d0-0581107395c9")
            iid = _guid("34723aff-0c9d-49d0-9896-7ab52df8cd8a")
            _check_hresult(self.ole.CoCreateInstance(ctypes.byref(clsid), None, 1,
                                                    ctypes.byref(iid), ctypes.byref(self.client)))
            for slot in (_CONNECTION_TIMEOUT, _TRANSACTION_TIMEOUT):
                _check_hresult(_com(self.client, slot, ctypes.c_long, _DWORD)(self.client, 650))
        except OSError:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        _release(self.client)
        self.client = _PTR()
        self.ole.CoUninitialize()

    def foreground(self):
        hwnd = self.user.GetForegroundWindow()
        if not hwnd:
            return None
        pid = _DWORD()
        self.user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        handle = self.kernel.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if not handle:
            return None
        try:
            path = ctypes.create_unicode_buffer(1024)
            size = _DWORD(len(path))
            if not self.kernel.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)):
                return None
            name = ntpath.basename(path.value).lower()
        finally:
            self.kernel.CloseHandle(handle)
        if not is_browser(name):
            return None
        title = ctypes.create_unicode_buffer(512)
        self.user.GetWindowTextW(hwnd, title, len(title))
        return hwnd, name, title.value

    def _bstr(self, interface, slot):
        result = _PTR()
        try:
            _check_hresult(_com(interface, slot, ctypes.c_long, _OUT_PTR)(interface, ctypes.byref(result)))
            return ctypes.wstring_at(result) if result else ""
        finally:
            self.automation.SysFreeString(result)

    @staticmethod
    def _integer(interface, slot):
        result = ctypes.c_int()
        _check_hresult(_com(interface, slot, ctypes.c_long, ctypes.POINTER(ctypes.c_int))(
            interface, ctypes.byref(result)))
        return result.value

    def _address_value(self, element):
        automation_id = self._bstr(element, _CURRENT_AUTOMATION_ID).casefold().strip()
        if automation_id not in ADDRESS_IDS:
            name = self._bstr(element, _CURRENT_NAME).casefold().strip()
            if name not in ADDRESS_NAMES:
                return ""
        if self._integer(element, _CURRENT_FOCUS):
            return ""
        pattern = _output(element, _CURRENT_PATTERN_AS, (ctypes.c_int, _VALUE_PATTERN),
                          (_PTR, ctypes.byref(self.value_iid)))
        try:
            return self._bstr(pattern, _CURRENT_VALUE) if pattern else ""
        finally:
            _release(pattern)

    def read_url(self, hwnd):
        deadline = time.monotonic() + 1.1
        pending = deque()
        walker = _output(self.client, _CONTROL_VIEW_WALKER)
        try:
            root = _output(self.client, _ELEMENT_FROM_HANDLE, (_PTR, hwnd))
            if not root or not walker:
                _release(root)
                return ""
            pending.append((root, 0))
            visited = 0
            while pending and visited < 180 and time.monotonic() < deadline:
                element, depth = pending.popleft()
                visited += 1
                try:
                    kind = self._integer(element, _CURRENT_CONTROL_TYPE)
                    if kind == _EDIT:
                        value = self._address_value(element)
                        if value and hwnd == self.user.GetForegroundWindow():
                            return value
                    if kind != _DOCUMENT and depth < 9:
                        child = _output(walker, _FIRST_CHILD, (_PTR, element))
                        while child:
                            pending.append((child, depth + 1))
                            if len(pending) >= 180 or time.monotonic() >= deadline:
                                break
                            child = _output(walker, _NEXT_SIBLING, (_PTR, child))
                except OSError:
                    continue
                finally:
                    _release(element)
        finally:
            for element, _ in pending:
                _release(element)
            _release(walker)
        return ""


class BrowserMonitor:
    """停用时等待，通知回调在工作线程执行，只传域名和风险级别。"""

    def __init__(self, callback, *, interval=1.5, cooldown=600):
        self.callback = callback
        self.interval = interval
        self.cooldown = cooldown
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._enabled = False
        self._closed = False
        self._generation = 0
        self._whitelist = frozenset()
        self._thread = None
        self._analysis_thread = None
        self._targets = Queue(maxsize=1)
        self._alerts = OrderedDict()

    @property
    def active(self):
        with self._lock:
            return self._enabled and self._thread is not None and self._thread.is_alive()

    def configure(self, enabled, whitelist=()):
        if not SUPPORTED:
            return
        domains = whitelist_domains(whitelist)
        with self._lock:
            if self._closed:
                return
            if bool(enabled) != self._enabled or domains != self._whitelist:
                self._generation += 1
            self._enabled, self._whitelist = bool(enabled), domains
            if enabled and (self._thread is None or not self._thread.is_alive()):
                if self._analysis_thread is None or not self._analysis_thread.is_alive():
                    self._analysis_thread = threading.Thread(target=self._analyze, name="pureip-web-analysis",
                                                             daemon=True)
                    self._analysis_thread.start()
                self._thread = threading.Thread(target=self._run, name="pureip-browser-monitor", daemon=True)
                self._thread.start()
        self._wake.set()

    def close(self):
        with self._lock:
            self._closed = True
            self._enabled = False
            self._generation += 1
            self._offer(None)
        self._wake.set()

    def _offer(self, item):
        """Keep the most recent pending target while a check is running."""
        try:
            self._targets.put_nowait(item)
        except Full:
            with suppress(Empty):
                self._targets.get_nowait()
            self._targets.put_nowait(item)

    def _analyze(self):
        while True:
            item = self._targets.get()
            if item is None:
                return
            url, explicit_scheme, generation = item
            with self._lock:
                if self._closed:
                    return
                if not self._enabled or generation != self._generation:
                    continue
            with suppress(OSError, ValueError):
                self._dispatch(analyze_url(url, check_tls=explicit_scheme), generation)

    def _dispatch(self, result, generation):
        host = result["host"]
        now = time.monotonic()
        with self._lock:
            if (self._closed or not self._enabled or self._generation != generation
                    or is_whitelisted(host, self._whitelist) or result.get("skipped")):
                return
            last = self._alerts.get(host)
            alert = result["level"] in (STATUS_RISK, STATUS_WARN) and (last is None or now - last >= self.cooldown)
            if alert:
                self._alerts[host] = now
                self._alerts.move_to_end(host)
                if len(self._alerts) > 256:
                    self._alerts.popitem(last=False)
            row = {key: result[key] for key in ("host", "level", "score", "label")}
            row.update(alert=alert, time=time.time())
            with suppress(Exception):
                self.callback(row)

    def _inspect(self, backend, previous, generation, whitelist):
        current = backend.foreground()
        if not current:
            return None
        hwnd, process, _ = current
        if current == previous or not is_browser(process):
            return current
        value = backend.read_url(hwnd)
        target = monitor_target(value, whitelist)
        if target:
            url, explicit_scheme = target
            with self._lock:
                if self._enabled and not self._closed and generation == self._generation:
                    self._offer((url, explicit_scheme, generation))
        return current

    def _run(self):
        try:
            with _WindowsBrowser() as backend:
                previous = None
                previous_generation = -1
                while True:
                    self._wake.clear()
                    with self._lock:
                        enabled, closed = self._enabled, self._closed
                        generation, whitelist = self._generation, self._whitelist
                    if closed:
                        return
                    if enabled:
                        if previous_generation != generation:
                            previous = None
                            previous_generation = generation
                        with suppress(OSError, ValueError):
                            previous = self._inspect(backend, previous, generation, whitelist)
                    self._wake.wait(self.interval if enabled else None)
        except (OSError, AttributeError):
            return
