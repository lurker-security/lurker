"""Authenticated loopback transport for the local browser client."""

import json
import re
import secrets
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from lurker_lab.common.records import bounded_regular_file, load_json

from .uploads import BODY_LIMIT, uploaded_run

DIST = Path(__file__).resolve().parents[1] / "web/dist"
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}


def fields(data, *keys):
    if not isinstance(data, dict) or data.keys() != set(keys):
        raise ValueError("Missing or unexpected request fields.")
    if "revision" in data and not isinstance(data["revision"], str):
        raise ValueError("Refresh the page before making changes.")
    return (data[key] for key in keys)


def run_args(params):
    args = fields(params, "build", "campaign", "hosts", "matrix", "revision")
    if not isinstance(params["hosts"], list) or not params["hosts"]:
        raise ValueError("Select at least one host.")
    return args


def route(center, method, path, params):
    if method == "GET":
        if path == "/api/overview":
            fields(params)
            if center.needs_setup():
                return {"setup": str(center.config)}
            return center.overview()
        if path == "/api/matrix":
            return center.matrix(*fields(params, "campaign", "revision"))
        if path == "/api/job":
            return center.detail(*fields(params, "id"))
        if path == "/api/log":
            return center.case_log(*fields(params, "id", "key"))
    if method == "POST":
        if path == "/api/setup":
            return center.setup(*fields(params, "output_root", "parallel_hosts"))
        if path == "/api/host":
            return center.update_host(*fields(params, "action", "name", "fields", "revision"))
        if path == "/api/run":
            return center.submit(*run_args(params))
        if path == "/api/control":
            return center.control(*fields(params, "id", "action"))
    raise ValueError("Unknown command.")


class Handler(BaseHTTPRequestHandler):
    timeout = 15
    server_version = "Lurker"
    sys_version = ""

    def log_message(self, *args):
        # Request paths can include host names. Keep the console free of request data.
        pass

    def send(self, status, content_type, data):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'; img-src 'self' data:; font-src 'self' data:",
        )
        self.end_headers()
        self.wfile.write(data)

    def reply(self, status, value):
        self.send(
            status, "application/json", json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
        )

    def static(self, path):
        asset = "index.html" if path == "/" else path.removeprefix("/")
        suffix = Path(asset).suffix
        if asset != "index.html" and (
            not re.fullmatch(r"assets/[a-zA-Z0-9_][a-zA-Z0-9_.-]*", asset)
            or suffix not in TYPES
            or suffix == ".html"
        ):
            return self.reply(404, {"error": "No such page."})
        file = self.server.directory / asset
        try:
            if file.parent.is_symlink():
                raise ValueError("Linked asset folder")
            data = bounded_regular_file(file, 16 * 1024 * 1024)
        except (ValueError, OSError):
            return self.reply(404, {"error": "No such asset."})
        return self.send(200, TYPES[suffix], data)

    def content_length(self):
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or "Transfer-Encoding" in self.headers
            or len(self.headers.get_all("Content-Length", [])) != 1
            or not re.fullmatch("[1-9][0-9]{0,15}", self.headers["Content-Length"])
        ):
            raise ValueError("Send a content type and length.")
        return int(self.headers["Content-Length"])

    def payload(self):
        length = self.content_length()
        if self.headers["Content-Type"] != "application/json" or length > BODY_LIMIT:
            raise ValueError("Send a JSON request within the size limit.")
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request.")
        return load_json(data)

    def handle_request(self):
        if self.headers.get_all("Host") != [self.server.address] or self.headers.get_all(
            "Origin", []
        ) not in ([], [self.server.origin]):
            return self.reply(403, {"error": "Use the local command center address."})
        try:
            url = urlsplit(self.path)
            if url.scheme or url.netloc or url.fragment:
                raise ValueError("Use a local request path.")
            if self.command == "GET" and not url.path.startswith("/api/"):
                return self.static(url.path)
            auth = self.headers.get_all("Authorization", [])
            if len(auth) != 1 or not secrets.compare_digest(auth[0].encode(), self.server.authorization):
                return self.reply(401, {"error": "Open the private URL printed by the running web command."})
            if self.command == "GET":
                pairs = parse_qsl(url.query, strict_parsing=True, max_num_fields=3)
                params = dict(pairs)
                if len(params) != len(pairs):
                    raise ValueError("Duplicate parameters.")
            else:
                if url.query:
                    raise ValueError("Unexpected query string.")
                if url.path == "/api/run" and self.headers.get_content_type() == "multipart/form-data":
                    with uploaded_run(
                        self.server.center,
                        self.rfile,
                        self.headers.get_param("boundary"),
                        self.content_length(),
                    ) as (params, paths):
                        result = self.server.center.submit(*run_args(params), build_files=paths)
                    return self.reply(200, result)
                params = self.payload()
            result = route(self.server.center, self.command, url.path, params)
        except (ValueError, TypeError, KeyError, RecursionError) as error:
            return self.reply(400, {"error": str(error)[:1024]})
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            return self.reply(409, {"error": str(error)[:1024]})
        return self.reply(200, result)

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()


class Server(ThreadingHTTPServer):
    # Stopping the web client must let an accepted submission finish or roll back.
    daemon_threads = False

    def __init__(self, center, port=0, directory=DIST):
        self.directory = Path(directory)
        if self.directory.is_symlink() or not (self.directory / "index.html").is_file():
            raise ValueError("Build the browser client first. In src/web run npm ci and npm run build.")
        if not 0 <= port <= 65535:
            raise ValueError("Port must be between 0 and 65535.")
        if not center.needs_setup():
            center.site()
        super().__init__(("127.0.0.1", port), Handler)
        token = secrets.token_urlsafe(32)
        self.center = center
        self.address = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.address
        self.authorization = ("Bearer " + token).encode()
        # A URL fragment is visible only in the browser. It never reaches access logs.
        self.url = self.origin + "/#" + token


def serve(center, port):
    with Server(center, port) as server:
        print("Open this private URL on the coordinator. Press Ctrl+C to stop the web client.", flush=True)
        print(server.url, flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
