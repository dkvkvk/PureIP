"""使用当前 Windows 用户的 DPAPI 保护本机凭据。"""

import base64
import ctypes
import sys

from .winapi import bind


CRYPTPROTECT_UI_FORBIDDEN = 0x1


class SecretError(OSError):
    """本机凭据无法加密或解密。"""


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _crypt(data, *, decrypt):
    if sys.platform != "win32":
        raise SecretError("DPAPI 仅在 Windows 上可用")

    from ctypes import wintypes

    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32")
        blob = ctypes.POINTER(_DataBlob)
        name = "CryptUnprotectData" if decrypt else "CryptProtectData"
        description = ctypes.POINTER(wintypes.LPWSTR) if decrypt else wintypes.LPCWSTR
        crypt = bind(crypt32, name, (
            blob, description, blob, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, blob,
        ), wintypes.BOOL)
        free = bind(kernel32, "LocalFree", (ctypes.c_void_p,), ctypes.c_void_p)
    except (OSError, AttributeError) as exc:
        raise SecretError("无法加载 Windows DPAPI") from exc

    buffer = ctypes.create_string_buffer(data)
    source = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    result = _DataBlob()
    try:
        if not crypt(ctypes.byref(source), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN,
                     ctypes.byref(result)):
            raise SecretError("Windows DPAPI 操作失败（%d）" % ctypes.get_last_error())
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        if result.pbData:
            free(ctypes.cast(result.pbData, ctypes.c_void_p))


def protect(text: str) -> str:
    if not isinstance(text, str):
        raise SecretError("API key 必须是文本")
    try:
        data = text.encode("utf-8")
    except UnicodeError as exc:
        raise SecretError("API key 不是有效的 UTF-8 文本") from exc
    return base64.b64encode(_crypt(data, decrypt=False)).decode("ascii")


def unprotect(token: str) -> str:
    if not isinstance(token, str):
        raise SecretError("API key 密文必须是文本")
    try:
        data = base64.b64decode(token, validate=True)
        return _crypt(data, decrypt=True).decode("utf-8")
    except ValueError as exc:
        raise SecretError("API key 密文格式无效") from exc
