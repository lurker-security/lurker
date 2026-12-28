import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from lurker_build.center.service import CommandCenter
from lurker_build.center.web import WebServer


class WebTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.center = CommandCenter(self.root / "conf/site.toml")
        dist = self.root / "dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text("Lurker Build")
        (dist / "assets/app.js").write_text("app")
        (dist / "assets/outside.js").symlink_to(self.root / "dist/index.html")
        self.server = self.enterContext(WebServer(self.center, dist=dist))
        worker = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.server.shutdown)
        self.headers = {
            "Authorization": "Bearer " + self.server.token,
            "Origin": self.server.origin,
            "Content-Type": "application/json",
        }

    def request(self, path, body=None, expected=200, headers=None):
        client = HTTPConnection(*self.server.server_address, timeout=5)
        try:
            client.request(
                "GET" if body is None else "POST",
                path,
                None if body is None else json.dumps(body),
                headers=self.headers if headers is None else headers,
            )
            response = client.getresponse()
            value = response.read()
            self.assertEqual(response.status, expected, value)
            self.assertNotIn("Access-Control-Allow-Origin", response.headers)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
            if response.headers.get_content_type() == "application/json":
                return json.loads(value)
            return value
        finally:
            client.close()

    def test_private_loopback_session_and_static_file_boundary(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertTrue(self.server.url.endswith("#token=" + self.server.token))
        self.assertEqual(self.request("/", headers={}), b"Lurker Build")
        self.assertEqual(self.request("/assets/app.js"), b"app")
        for path in (
            "/assets/outside.js",
            "/../conf/site.toml",
            "/assets/../index.html",
            "/assets/%2e%2e/app.js",
        ):
            self.request(path, expected=404)
        self.request("/api/state", expected=401, headers={})
        self.request("/api/state", expected=401, headers={"Authorization": "Bearer nope"})
        self.request("/api/state", expected=403, headers=self.headers | {"Host": "example.org"})
        self.request("/api/state", expected=403, headers=self.headers | {"Origin": "null"})
        self.request("/api/hosts", {}, expected=403, headers={"Authorization": self.headers["Authorization"]})
        self.request("/api/start", {}, expected=403, headers=self.headers | {"Content-Type": "text/plain"})
        self.request("/api/hosts", {"data": "x" * 20000}, expected=413)
        self.request("/api/action", expected=404)
        self.assertFalse(self.center.config.exists())

    def test_web_theme_persists_across_ports_without_changing_the_inventory_or_terminal(self):
        self.assertEqual(self.request("/api/state")["web_theme"], "material-dark")
        self.request("/api/theme", {"theme": "solarized-light"})
        self.request("/api/theme", {"theme": "unknown"}, expected=400)
        self.request("/api/theme", {"theme": "material-dark", "path": "site.toml"}, expected=400)
        self.assertFalse(self.center.config.exists())
        self.assertFalse((self.center.config.parent / ".lurker-build-theme").exists())
        with WebServer(self.center, dist=self.server.dist) as other:
            self.assertNotEqual(other.server_port, self.server.server_port)
            self.assertEqual(other.preference.read_text().strip(), "solarized-light")
            self.assertEqual(other.preference.stat().st_mode & 0o077, 0)
        self.assertEqual(self.request("/api/state")["web_theme"], "solarized-light")

    def test_real_inventory_roundtrip_and_stale_submissions(self):
        state = self.request("/api/state")
        self.assertEqual(state["hosts"], [])
        data = {
            "action": "add",
            "host": "debian",
            "fields": {"ssh": "worker", "port": 2201},
            "version": state["config_version"],
        }
        saved = self.request("/api/hosts", data)
        self.assertEqual(self.request("/api/state")["hosts"][0]["ssh"], "worker")
        self.request("/api/hosts", data | {"action": "remove"}, expected=400)
        data["version"] = saved["config_version"]
        self.request("/api/hosts", data | {"fields": {"devices": []}}, expected=400)
        self.request("/api/hosts", data | {"action": "remove", "fields": {}})
        self.assertEqual(self.request("/api/state")["hosts"], [])

    def test_typed_requests_delegate_to_shared_build_service(self):
        data = {"hosts": ["debian"], "kind": "build", "commit": "HEAD", "version": "v1"}
        with patch.object(self.center, "start", return_value="operation") as start:
            self.request("/api/start", data | {"repo": "/other"}, expected=400)
            self.assertEqual(self.request("/api/start", data), {"operation": "operation"})
            start.assert_called_once_with(["debian"], "HEAD", "build", expected="v1")
        with patch.object(self.center, "action", return_value="operation") as action:
            self.request("/api/action", {"job": "id", "action": "abort"})
            action.assert_called_once_with("id", "abort")
        self.request("/api/logs", {"job": "invalid", "name": "/etc/passwd"}, expected=400)
        self.request("/api/action", {"job": "invalid", "action": "delete"}, expected=400)
