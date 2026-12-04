"""按配置目录协调主窗口，使用经过身份验证的本机连接转发参数。"""

import ctypes
import hashlib
import json
import os
import secrets
import socket
import sys
import threading
import time
from contextlib import suppress
from queue import Full, Queue

from .config import _read_json, _write_json
from .winapi import bind


LOOPBACK = "127.0.0.1"
START_TIMEOUT = 5
MESSAGE_TIMEOUT = 0.4
MAX_MESSAGE_BYTES = 16 * 1024
ACK = b"OK\n"
ERROR_ALREADY_EXISTS = 183


class InstanceError(OSError):
    """无法启动主实例或联络现有实例。"""


def _try_lock(directory):
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create = bind(kernel32, "CreateMutexW",
                      (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR), wintypes.HANDLE)
        close = bind(kernel32, "CloseHandle", (wintypes.HANDLE,), wintypes.BOOL)
        digest = hashlib.sha256(os.fsencode(directory)).hexdigest()
        ctypes.set_last_error(0)
        handle = create(None, False, "Global\\dkly-ip-terminal-" + digest)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            close(handle)
            return None
        return lambda: close(handle)

    import fcntl

    fd = os.open(os.path.join(directory, "instance.lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, PermissionError):
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    # 保留文件，避免下一个进程在不同 inode 上同时取得锁。
    return lambda: os.close(fd)


def _read_line(connection, limit):
    """在固定时间和字节数内读取一条 TCP 消息。"""
    deadline = time.monotonic() + MESSAGE_TIMEOUT
    payload = bytearray()
    while len(payload) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        connection.settimeout(remaining)
        chunk = connection.recv(min(4096, limit - len(payload)))
        if not chunk:
            break
        payload.extend(chunk)
        if b"\n" in chunk:
            return bytes(payload) if payload.endswith(b"\n") else b""
    return b""


class Instance:
    def __init__(self, directory):
        self.directory = os.path.normcase(os.path.realpath(directory))
        self._path = os.path.join(self.directory, "instance.json")
        self._release = None
        self._server = None
        self._listener = None
        self._stopping = threading.Event()
        self._token = secrets.token_urlsafe(32)
        self.requests = Queue(maxsize=32)

    def start(self, args) -> bool:
        """取得锁并监听时返回 True，参数已转发到主实例时返回 False。"""
        os.makedirs(self.directory, exist_ok=True)
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            self._release = _try_lock(self.directory)
            if self._release is not None:
                try:
                    self._listen()
                except BaseException:
                    self.close()
                    raise
                return True
            if self._forward(args):
                return False
            if time.monotonic() >= deadline:
                raise InstanceError("无法连接正在运行的 dkly IP Terminal")
            # 已取得锁的实例可能还没发布端口，也可能正在退出。
            time.sleep(0.05)

    def _listen(self):
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.bind((LOOPBACK, 0))
        self._server.listen()
        self._server.settimeout(0.1)
        _write_json(self._path, {"port": self._server.getsockname()[1], "token": self._token})
        self._listener = threading.Thread(target=self._serve, name="dkly-instance", daemon=True)
        self._listener.start()

    def _serve(self):
        while not self._stopping.is_set():
            try:
                connection, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                with suppress(OSError, ValueError, RecursionError, Full):
                    message = json.loads(_read_line(connection, MAX_MESSAGE_BYTES))
                    if not isinstance(message, dict):
                        continue
                    token, args = message.get("token"), message.get("argv")
                    if not isinstance(token, str) or not token.isascii():
                        continue
                    if (secrets.compare_digest(token, self._token) and isinstance(args, list)
                            and all(isinstance(arg, str) for arg in args)):
                        self.requests.put_nowait(args)
                        connection.sendall(ACK)

    def _forward(self, args):
        data = _read_json(self._path, {})
        port, token = data.get("port"), data.get("token")
        if type(port) is not int or not 0 < port <= 65535 or not isinstance(token, str):
            return False
        message = (json.dumps({"token": token, "argv": args}) + "\n").encode("ascii")
        if len(message) > MAX_MESSAGE_BYTES:
            raise InstanceError("启动参数太长，无法转发给正在运行的窗口")
        try:
            with socket.create_connection((LOOPBACK, port), timeout=MESSAGE_TIMEOUT) as connection:
                connection.sendall(message)
                return _read_line(connection, len(ACK)) == ACK
        except OSError:
            return False

    def close(self):
        if self._release is None:
            return
        self._stopping.set()
        try:
            if self._server is not None:
                self._server.close()
            if self._listener is not None and self._listener.ident is not None:
                self._listener.join()
            with suppress(OSError):
                os.unlink(self._path)
        finally:
            self._release()
            self._release = None
