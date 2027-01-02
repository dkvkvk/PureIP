"""One short-lived browser check. Only the loopback interface receives candidates."""

import ipaddress
import json
import secrets
import socket
import time
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer


@dataclass(frozen=True)
class BrowserSample:
    state: str = "unavailable"
    https: tuple = field(default=(), repr=False)
    candidates: tuple = field(default=(), repr=False)
    masked: bool = False
    local: bool = False


def normalized_ip(value):
    if not isinstance(value, str) or "%" in value or len(value) > 45:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def public_ip(value):
    ip = normalized_ip(value)
    if ip and ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback):
        return str(ip)
    return ""


def parse_sample(data):
    """Allow only the two HTTPS observations and bounded ICE address lists, never SDP."""
    if not isinstance(data, dict) or set(data) != {"state", "v4", "v6", "host", "srflx", "masked"}:
        raise ValueError("Bad fields")
    if data["state"] not in ("complete", "timeout", "unsupported", "error") or type(data["masked"]) is not bool:
        raise ValueError("Bad state")
    https = []
    for family in (4, 6):
        value = data["v%d" % family]
        if value == "":
            continue
        ip = public_ip(value)
        if not ip or ipaddress.ip_address(ip).version != family:
            raise ValueError("Bad echo")
        https.append(ip)
    local = False
    candidates = []
    for kind in ("host", "srflx"):
        values = data[kind]
        if not isinstance(values, list) or len(values) > 16:
            raise ValueError("Bad ICE list")
        for value in values:
            ip = normalized_ip(value)
            if not ip or ip.is_unspecified or ip.is_multicast:
                raise ValueError("Bad candidate")
            if public_ip(value):
                candidates.append(str(ip))
            elif kind == "host":
                local = True
    return BrowserSample(data["state"], tuple(https), tuple(dict.fromkeys(candidates)),
                         data["masked"], local)


class _LocalServer(TCPServer):
    allow_reuse_address = False

    def server_bind(self):
        # Do not look up the host name or bind on a LAN interface.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def get_request(self):
        conn, peer = super().get_request()
        conn.settimeout(0.5)
        return conn, peer

    def handle_error(self, request, client_address):
        # A browser may drop its speculative connection. Do not log request data.
        pass


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _valid(self):
        return (self.headers.get_all("Host") == [self.server.host]
                and self.path == self.server.path and self.server.result is None)

    def _reply(self, code, body=b""):
        self.send_response_only(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "connect-src 'self' https://api.ipify.org https://api6.ipify.org")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if not self._valid() or self.server.served:
            return self._reply(404)
        self.server.served = True
        self._reply(200, self.server.page)

    def do_POST(self):
        if (not self._valid() or not self.server.served
                or self.headers.get_all("Origin") != ["http://" + self.server.host]
                or self.headers.get_all("Content-Type") != ["application/json"]
                or "Transfer-Encoding" in self.headers):
            return self._reply(403)
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 4:
            return self._reply(400)
        length = int(lengths[0])
        if not 0 < length <= 2048:
            return self._reply(413)
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("Short read")
            self.server.result = parse_sample(json.loads(body))
        except (ValueError, RecursionError):
            return self._reply(400)
        self._reply(204)


def check_browser(page, cancel, timeout=10):
    """Run only after a manual click. Close the ephemeral listener even on failure."""
    if not page or cancel.is_set():
        return BrowserSample()
    try:
        content = Path(page).read_bytes()
        with _LocalServer(("127.0.0.1", 0), _Handler) as server:
            server.host = "127.0.0.1:%d" % server.server_address[1]
            server.path = "/" + secrets.token_urlsafe(24)
            server.page = content
            server.served = False
            server.result = None
            server.timeout = 0.15
            end = time.monotonic() + min(timeout, 10)
            if cancel.is_set() or not webbrowser.open("http://" + server.host + server.path):
                return BrowserSample()
            while not cancel.is_set() and server.result is None and time.monotonic() < end:
                server.handle_request()
            return server.result or BrowserSample("timeout")
    except (OSError, ValueError, webbrowser.Error):
        return BrowserSample()
