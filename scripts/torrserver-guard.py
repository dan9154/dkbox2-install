#!/usr/bin/env python3
"""Filter destructive TorrServer API calls while preserving native authentication."""

from __future__ import annotations

import base64
import http.client
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


BACKEND_HOST = os.environ.get("DKBOX_TS_BACKEND_HOST", "127.0.0.1")
BACKEND_PORT = int(os.environ.get("DKBOX_TS_BACKEND_PORT", "9086"))
BIND_PORT = int(os.environ.get("DKBOX_TS_GUARD_PORT", "9087"))
ROUTE_PREFIX = os.environ.get("DKBOX_TS_ROUTE_PREFIX", "").rstrip("/")
OWNER = ""  # Administration is available through the authenticated DKBOX console only.
MAX_BODY = 16 * 1024 * 1024
STREAM_CHUNK = 1024 * 1024
BACKEND_TIMEOUT = 24 * 60 * 60
HOP_BY_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}


def username(header: str) -> str:
    try:
        scheme, token = header.split(" ", 1)
        if scheme.lower() != "basic":
            return ""
        return base64.b64decode(token).decode("utf-8").split(":", 1)[0]
    except (ValueError, UnicodeError):
        return ""


def allowed_for_user(method: str, path: str, body: bytes) -> bool:
    raw = path.split("?", 1)[0]
    # ASP.NET/backend routing is case insensitive and decodes escaped paths.
    # Reject ambiguous paths instead of letting an encoded admin route bypass us.
    route = urllib.parse.unquote(raw).lower()
    # Lampa URL-encodes the displayed filename, including spaces/Cyrillic.
    # It is an opaque file path under the fixed read-only stream route.
    # Multi-file torrents also contain directory separators. Allow those,
    # but never encoded API routes, empty/dot segments or double encoding.
    stream_prefix = ROUTE_PREFIX + "/stream/"
    if raw.lower().startswith(stream_prefix):
        try:
            filename = urllib.parse.unquote(raw[len(stream_prefix):], errors="strict")
        except UnicodeDecodeError:
            return False
        return (method in {"GET", "HEAD"}
                and all(part not in {"", ".", ".."} for part in filename.split("/"))
                and not any(c in filename for c in ("\\", "%"))
                and not any(ord(c) < 32 or ord(c) == 127 for c in filename))
    if route != raw.lower() or '\\' in route or '//' in route or any(part in ('.','..') for part in route.split('/')):
        return False
    route = route.rstrip('/') or '/'
    if ROUTE_PREFIX and (route == ROUTE_PREFIX or route.startswith(ROUTE_PREFIX + "/")):
        route = route[len(ROUTE_PREFIX):] or "/"
    if route in {"/shutdown", "/mcp"} or route.startswith("/ssl/"):
        return False
    if route in {"/waf", "/tmdb/settings", "/gst/settings", "/gst/remove"}:
        return method == "GET"
    if route == "/storage/settings":
        return method == "GET"
    if route in {"/settings", "/torrents", "/cache", "/viewed"}:
        if method != "POST":
            return method == "GET"
        try:
            payload = json.loads(body or b"{}")
            if not isinstance(payload, dict):
                return False
            action = str(payload.get("action", "")).lower()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False
        safe = {
            "/settings": {"get"},
            "/torrents": {"add", "get", "list"},
            "/cache": {"get", "stat", "status"},
            "/viewed": {"list", "get"},
        }
        return action in safe[route]
    return method in {"GET", "HEAD"}


def copy_stream(response: http.client.HTTPResponse, output: object, method: str) -> int:
    """Copy a potentially multi-gigabyte response without buffering it in RAM."""
    if method == "HEAD":
        return 0
    copied = 0
    while True:
        chunk = response.read(STREAM_CHUNK)
        if not chunk:
            return copied
        output.write(chunk)
        copied += len(chunk)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_OPTIONS(self) -> None:
        """Answer browser preflight without performing an authenticated action.

        Lampa/TV clients may run on another origin. Authorization must be named
        explicitly: a wildcard allow-headers does not cover it in browsers.
        Actual requests still pass the action filter and backend authentication.
        """
        method = self.headers.get("Access-Control-Request-Method", "")
        origin = self.headers.get("Origin", "")
        try:
            parsed = urllib.parse.urlsplit(origin)
        except ValueError:
            self.send_error(403, "invalid origin")
            return
        headers = {h.strip().lower() for h in self.headers.get(
            "Access-Control-Request-Headers", "").split(",") if h.strip()}
        valid_origin = origin == "null" or (
            parsed.scheme in {"http", "https"} and bool(parsed.netloc)
            and not parsed.username and not parsed.password
            and not parsed.path and not parsed.query and not parsed.fragment
        )
        if (not valid_origin or method not in {"GET", "HEAD", "POST"}
                or not headers <= {"authorization", "content-type", "range", "x-requested-with"}
                or not allowed_for_user("GET", self.path, b"")):
            self.send_error(403, "preflight denied")
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Range, X-Requested-With")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _handle(self) -> None:
        if self.headers.get('Transfer-Encoding'):
            self.send_error(400, 'unsupported transfer encoding');return
        try:length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self.send_error(400, 'invalid content length');return
        if length < 0 or length > MAX_BODY:
            self.send_error(413, "request too large")
            return
        body = self.rfile.read(length) if length else b""
        user = username(self.headers.get("Authorization", ""))
        if not allowed_for_user(self.command, self.path, body):
            payload = b'{"error":"DKBOX: use the authenticated DKBOX console for administration"}\n'
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        headers = {
            key: value for key, value in self.headers.items()
            if key.lower() not in {"host", "connection", "content-length", "transfer-encoding"}
        }
        headers["Host"] = f"{BACKEND_HOST}:{BACKEND_PORT}"
        if body:
            headers["Content-Length"] = str(len(body))
        connection = http.client.HTTPConnection(BACKEND_HOST, BACKEND_PORT, timeout=BACKEND_TIMEOUT)
        try:
            connection.request(self.command, self.path, body=body or None, headers=headers)
            response = connection.getresponse()
            self.send_response(response.status)
            has_content_length = False
            for key, value in response.getheaders():
                lowered = key.lower()
                if lowered not in HOP_BY_HOP_HEADERS:
                    self.send_header(key, value)
                    has_content_length = has_content_length or lowered == "content-length"
            if not has_content_length:
                # http.client removes chunk framing. Close-delimited output keeps the
                # proxy valid without first collecting the complete response.
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            try:
                copy_stream(response, self.wfile, self.command)
            except (BrokenPipeError, ConnectionResetError, http.client.IncompleteRead):
                # A player closing a seek/range request is normal during playback.
                return
        finally:
            connection.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle

    def log_message(self, _format: str, *_args: object) -> None:
        return


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", BIND_PORT), Handler)
    server.serve_forever()
