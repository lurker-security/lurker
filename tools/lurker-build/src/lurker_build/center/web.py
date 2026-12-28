"""Authenticated same-origin command center on the operator's loopback interface."""

import json
import re
import secrets
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..common.console import clean
from ..common.records import bounded_regular_file, load_json
from . import preferences

DIST = Path(__file__).resolve().parents[3] / "dist"
MAX_REQUEST = 16384
TYPES = {
    "js": "text/javascript; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "woff2": "font/woff2",
    "png": "image/png",
    "svg": "image/svg+xml",
    "html": "text/html; charset=utf-8",
}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
)


class WebServer(ThreadingHTTPServer):
    # Finish any in-flight preparation and lock handoff on a clean Ctrl+C.
    daemon_threads = False

    def __init__(self, center, port=0, dist=DIST):
        if not 0 <= port <= 65535:
            raise ValueError("Choose a port from 0 to 65535")
        if not (dist / "index.html").is_file():
            raise ValueError(
                "Build the web client first. Run npm --prefix tools/lurker-build ci "
                "and npm --prefix tools/lurker-build run build."
            )
        self.center = center
        self.preference = center.config.parent / ".lurker-build-web-theme"
        self.dist = dist.resolve()
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    @property
    def url(self):
        # The browser removes this fragment before the first API request.
        return f"{self.origin}/#token={self.token}"


class Handler(BaseHTTPRequestHandler):
    server: WebServer
    timeout = 10
    server_version = "LurkerBuild"
    sys_version = ""

    def log_message(self, *args):
        # Never echo request paths or client-controlled strings to the terminal.
        pass

    def send(self, status, data, mime="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(data)

    def reply(self, status, value):
        self.send(status, json.dumps(value, allow_nan=False).encode())

    def do_GET(self):
        self.handle_client(False)

    def do_POST(self):
        self.handle_client(True)

    def handle_client(self, post):
        try:
            if self.headers.get_all("Host") != [self.server.host]:
                return self.reply(403, {"error": "Invalid local host"})
            origin = self.headers.get_all("Origin", [])
            if origin and origin != [self.server.origin]:
                return self.reply(403, {"error": "Untrusted origin"})
            if not self.path.startswith("/api/"):
                if post:
                    return self.reply(404, {"error": "Unknown endpoint"})
                return self.static_file()
            auth = self.headers.get("Authorization", "")
            if not auth.isascii() or not secrets.compare_digest(auth, "Bearer " + self.server.token):
                return self.reply(401, {"error": "Open the session link printed by lurker_build.py web."})
            if not post and self.path == "/api/state":
                return self.reply(
                    200,
                    self.server.center.snapshot() | {"web_theme": preferences.saved(self.server.preference)},
                )
            if not post or self.path not in (
                "/api/hosts",
                "/api/start",
                "/api/action",
                "/api/logs",
                "/api/theme",
            ):
                return self.reply(404, {"error": "Unknown endpoint"})
            if origin != [self.server.origin] or self.headers.get_content_type() != "application/json":
                return self.reply(403, {"error": "Expected a same-origin JSON request"})
            sizes = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(sizes) != 1 or not sizes[0].isdigit():
                return self.reply(400, {"error": "Send one JSON body with a length"})
            if not 0 < int(sizes[0]) <= MAX_REQUEST:
                return self.reply(413, {"error": "Request exceeds size limit"})
            data = load_json(self.rfile.read(int(sizes[0])))
            if not isinstance(data, dict):
                return self.reply(400, {"error": "Expected a JSON object"})
            return self.reply(200, self.api(data))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except (KeyError, TypeError, ValueError, RecursionError, OSError, subprocess.SubprocessError) as exc:
            self.reply(400, {"error": clean(exc)[:500]})

    def api(self, data):
        center = self.server.center
        if self.path == "/api/theme" and data.keys() == {"theme"}:
            preferences.save(self.server.preference, data["theme"])
            return {"web_theme": data["theme"]}
        if self.path == "/api/logs" and "job" in data and data.keys() <= {"job", "name", "before"}:
            return center.logs(**data)
        if self.path == "/api/action" and data.keys() == {"job", "action"}:
            return {"operation": center.action(data["job"], data["action"])}
        if not isinstance(data.get("version"), str):
            raise TypeError("Refresh the host inventory first")
        if self.path == "/api/hosts" and data.keys() == {"action", "host", "fields", "version"}:
            site = center.edit(data["action"], data["host"], data["fields"], expected=data["version"])
            return {"config_version": site.sha256}
        if self.path == "/api/start" and data.keys() == {"hosts", "commit", "kind", "version"}:
            operation = center.start(data["hosts"], data["commit"], data["kind"], expected=data["version"])
            return {"operation": operation}
        raise ValueError("Unexpected request fields")

    def static_file(self):
        if self.path == "/":
            relative = "index.html"
        elif self.path == "/lurker.png" or re.fullmatch(
            r"/assets/[\w.-]+\.(?:js|css|woff2|png|svg)", self.path
        ):
            relative = self.path[1:]
        else:
            return self.reply(404, {"error": "Page not found"})
        file = self.server.dist / relative
        if not file.resolve().is_relative_to(self.server.dist) or not file.is_file() or file.is_symlink():
            return self.reply(404, {"error": "Asset not found"})
        self.send(200, bounded_regular_file(file, 8 * 1024**2), TYPES[file.suffix[1:]])


def serve(center, port):
    with WebServer(center, port) as server:
        print(
            f"Open {server.url}\nKeep this session link private. Press Ctrl+C to stop the web client.",
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
