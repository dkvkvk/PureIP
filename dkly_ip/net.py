"""Shared HTTPS defaults and bounded response readers."""

import http.client
import ssl
import threading
import urllib.error

from . import __version__


USER_AGENT = "PureIP/" + __version__
_context = None
_context_lock = threading.Lock()


def get_ssl_context():
    """Reuse the system trust store for outbound TLS without mutating it per request."""
    global _context
    if _context is None:
        with _context_lock:
            if _context is None:
                context = ssl.create_default_context()
                context.options |= getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
                _context = context
    return _context


def read_bounded(response, limit):
    """Read a complete response up to the given byte limit."""
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Response exceeds %d bytes" % limit)
    return data


def is_transient_transport_error(exc):
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return False
    if isinstance(reason, (ssl.SSLError, ConnectionResetError, ConnectionAbortedError,
                           BrokenPipeError, http.client.RemoteDisconnected)):
        return True
    text = str(reason)
    return "EOF" in text or "No such file or directory" in text
