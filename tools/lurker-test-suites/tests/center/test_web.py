import json
import threading
from http.client import HTTPConnection
from unittest.mock import patch
from urllib.parse import urlencode

import pytest
from lurker_test_suites.center import Center
from lurker_test_suites.web import Server
from release_fixture import BUILD


@pytest.fixture
def web(lab, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html>Ready</html>")
    (dist / "assets/app-QwErTy.js").write_text("ready()")
    (dist / "assets/link.js").symlink_to(lab.path)
    (dist / "private.toml").write_text("hidden")
    with Server(Center(lab.path), directory=dist) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def request(server, path, body=None, *, auth=True, **headers):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    if auth:
        headers.setdefault("Authorization", "Bearer " + server.url.split("#")[1])
    if body is not None:
        headers.setdefault("Content-Type", "application/json")
    data = body if body is None or isinstance(body, bytes) else json.dumps(body)
    try:
        connection.request("GET" if body is None else "POST", path, data, headers)
        response = connection.getresponse()
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("Access-Control-Allow-Origin") is None
        assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
        value = response.read()
        if response.getheader("Content-Type") == "application/json":
            value = json.loads(value)
        return response.status, value
    finally:
        connection.close()


def test_loopback_static_assets_only(web):
    assert web.server_address[0] == "127.0.0.1"
    assert request(web, "/", auth=False) == (200, b"<html>Ready</html>")
    assert request(web, "/assets/app-QwErTy.js", auth=False) == (200, b"ready()")
    for path in (
        "/private.toml",
        "/assets/link.js",
        "/assets/../index.html",
        "/assets/%2e%2e/x.js",
        "/../conf/site.toml",
    ):
        assert request(web, path)[0] == 404


def test_every_command_requires_token_and_rejects_foreign_origin_and_host(web):
    assert request(web, "/api/overview", auth=False)[0] == 401
    assert request(web, "/api/host", {}, auth=False)[0] == 401
    assert request(web, "/api/overview", Authorization="Bearer bad")[0] == 401
    assert request(web, "/api/overview", Host="other.test")[0] == 403
    assert request(web, "/api/host", {}, Origin="https://other.test")[0] == 403
    assert request(web, "/api/overview", Origin=web.origin)[0] == 200
    assert request(web, "/api/job?id=one&id=two")[0] == 400
    assert request(web, "/api/run", b'{"build":"a","build":"b"}')[0] == 400
    assert request(web, "/api/run", b"{}", **{"Content-Type": "text/plain"})[0] == 400
    assert request(web, "/api/run", b"{}", **{"Content-Length": "9000000"})[0] == 400
    assert request(web, "/api/host", {"action": "remove", "name": "ubuntu", "fields": {}})[0] == 400


def test_http_uses_one_durable_inventory_and_exact_cells(web):
    revision = request(web, "/api/overview")[1]["revision"]
    add = {
        "action": "add",
        "name": "builder",
        "fields": {"ssh": "lab-b", "output_root": "/work", "target": "macos"},
        "revision": revision,
    }
    assert request(web, "/api/host", add, Origin=web.origin)[1][-1]["id"] == "builder"
    assert request(web, "/api/host", add)[0] == 400
    revision = request(web, "/api/overview")[1]["revision"]
    params = {"campaign": "commands", "revision": revision}
    code, matrix = request(web, "/api/matrix?" + urlencode(params))
    assert code == 200 and any("builder" in row["cells"] for row in matrix)
    choice = next(
        row["variant"]
        for row in matrix
        if "debian" in row["cells"] and not row["cells"]["debian"]["excluded"]
    )
    payload = dict(**params, build=BUILD, hosts=["debian"], matrix={"debian": [choice]})
    with patch.object(web.center, "submit", return_value=[{"id": "result"}]) as submit:
        assert request(web, "/api/run", payload | {"hosts": None})[0] == 400
        assert request(web, "/api/run", payload | {"revision": None})[0] == 400
        assert request(web, "/api/run", payload) == (200, [{"id": "result"}])
        submit.assert_called_once_with(BUILD, "commands", ["debian"], {"debian": [choice]}, revision)


def test_job_actions_and_detail_only_expose_the_requested_host(web, run):
    import os

    lease = run.acquire()
    try:
        job_id = run.id + ".debian"
        run.directory.joinpath("coordinator.log").write_text("debian live\nubuntu private\n")
        assert request(web, "/api/job?id=" + job_id)[1]["log"] == ["debian live"]
        assert request(web, "/api/control", {"id": job_id, "action": "pause"})[1][0]["status"] == "pausing"
        assert request(web, "/api/overview")[1]["jobs"][1]["status"] == "queued"
        assert request(web, "/api/log?" + urlencode({"id": job_id, "key": "../control.json"}))[0] == 400
        assert request(web, "/api/control", {"id": job_id, "action": "delete"})[0] == 400
    finally:
        os.close(lease)


def test_web_cli_uses_a_stable_origin_and_custom_ports(lab):
    from lurker_lab.suites.cli import main

    with patch("lurker_test_suites.web.serve") as serve:
        assert main(["web", "--config", str(lab.path)]) == 0
        assert serve.call_args.args[0].config == lab.path
        assert serve.call_args.args[1] == 8765
        assert main(["web", "--config", str(lab.path), "--port", "0"]) == 0
        assert serve.call_args.args[1] == 0


def test_fresh_server_initializes_a_private_site_only_on_explicit_authenticated_request(tmp_path):
    config = tmp_path / "conf/site.toml"
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("Ready")
    center = Center(config)
    with Server(center, directory=dist) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            assert request(server, "/api/overview") == (200, {"setup": str(config)})
            data = {"output_root": str(tmp_path / "lab"), "parallel_hosts": 3}
            assert request(server, "/api/setup", data, auth=False)[0] == 401
            for change in (
                {"parallel_hosts": 0},
                {"parallel_hosts": True},
                {"output_root": ""},
                {"output_root": "relative"},
                {"config": "/tmp/ignored"},
            ):
                assert request(server, "/api/setup", data | change)[0] == 400
            assert not config.exists() and not (tmp_path / "lab").exists()
            assert request(server, "/api/setup", data)[0] == 200
            original = config.read_bytes()
            assert config.stat().st_mode & 0o777 == 0o600
            assert (tmp_path / "lab/test").is_dir()
            dashboard = request(server, "/api/overview")[1]
            assert dashboard["hosts"] == [] and dashboard["parallel_hosts"] == 3
            assert request(server, "/api/setup", data | {"parallel_hosts": 1})[0] == 409
            assert config.read_bytes() == original
        finally:
            server.shutdown()
            thread.join(5)


def test_first_use_rejects_an_unsafe_workspace_and_never_replaces_a_bad_site(tmp_path):
    config = tmp_path / "site.toml"
    center = Center(config)
    workspace = tmp_path / "shared"
    workspace.mkdir()
    workspace.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        center.setup(str(workspace), 2)
    assert center.needs_setup() and not config.exists()
    config.write_text("not a valid site")
    assert not center.needs_setup()
    with pytest.raises(FileExistsError):
        center.setup(str(tmp_path / "replacement"), 2)
    assert config.read_text() == "not a valid site"
    assert not (tmp_path / "replacement").exists()


def test_web_shutdown_drains_accepted_submissions(web):
    from concurrent.futures import ThreadPoolExecutor

    accepted = threading.Event()
    finish = threading.Event()

    def submit(*args):
        accepted.set()
        assert finish.wait(5)
        return [{"id": "pending"}]

    payload = {"build": BUILD, "campaign": "commands", "hosts": ["debian"], "matrix": None, "revision": "a"}
    with patch.object(web.center, "submit", submit), ThreadPoolExecutor(2) as clients:
        response = clients.submit(request, web, "/api/run", payload)
        try:
            assert accepted.wait(5)
            web.shutdown()
            closing = clients.submit(web.server_close)
            with pytest.raises(TimeoutError):
                closing.result(0.1)
        finally:
            finish.set()
        assert response.result(5) == (200, [{"id": "pending"}])
        closing.result(5)
