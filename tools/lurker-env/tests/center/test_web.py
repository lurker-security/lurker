import asyncio
from contextlib import asynccontextmanager

import pytest
from aiohttp.test_utils import TestClient, TestServer
from conftest import wait_for

from lurker_center.web import application

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@asynccontextmanager
async def client(workspace):
    dist = workspace.path.parent / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("Lurker Env")
    (dist / "assets/main-abc.js").write_text("console.log('ok')")
    (dist / "assets/secret.js").symlink_to(workspace.path)
    async with TestClient(TestServer(application(workspace, TOKEN, dist))) as browser:
        yield browser


def test_web_requires_a_built_client(workspace, tmp_path):
    with pytest.raises(ValueError, match="npm"):
        application(workspace, TOKEN, tmp_path)


def test_local_assets_and_authenticated_api(workspace, tmp_path):
    async def exercise():
        async with client(workspace) as browser:
            index = await browser.get("/")
            assert await index.text() == "Lurker Env"
            assert "frame-ancestors 'none'" in index.headers["Content-Security-Policy"]
            assert index.headers["Cache-Control"] == "no-store"
            assert (await browser.get("/assets/main-abc.js")).status == 200
            assert (await browser.get("/assets/secret.js")).status == 404
            assert (await browser.get("/site.toml", headers=AUTH)).status == 404
            assert (await browser.get("/api/state")).status == 401
            assert (await browser.get(f"/api/state?token={TOKEN}")).status == 401
            for key, value in (("Origin", "http://other.test"), ("Host", "other.test")):
                response = await browser.get("/api/state", headers={**AUTH, key: value})
                assert response.status == 403
            response = await browser.get("/api/state", headers=AUTH)
            data = await response.json()
            assert not data["jobs"] and len(data["hosts"]) == 2
            assert not (tmp_path / "ssh.calls").exists()
            assert "Access-Control-Allow-Origin" not in response.headers

    asyncio.run(exercise())


def test_host_edits_and_submissions_require_a_current_revision(workspace):
    async def exercise():
        async with client(workspace) as browser:
            start = workspace.snapshot()["revision"]
            add = {"action": "add", "name": "ubuntu", "fields": {"ssh": "node3"}, "revision": start}
            response = await browser.post("/api/hosts", headers=AUTH, json=add)
            assert (await response.json())[-1]["id"] == "ubuntu"
            assert (await browser.post("/api/hosts", headers=AUTH, json=add)).status == 400
            run = {"kind": "setup", "hosts": "all", "revision": start}
            assert (await browser.post("/api/jobs", headers=AUTH, json=run)).status == 400
            run.update(revision=workspace.snapshot()["revision"])
            for change in ({"hosts": []}, {"kind": []}, {"upgrade": 1}, {"repo": "/tmp"}, {"hosts": [0]}):
                assert (await browser.post("/api/jobs", headers=AUTH, json=run | change)).status == 400
            assert (await browser.post("/api/jobs", headers=AUTH, data="{}")).status == 400
            assert (await browser.post("/api/jobs", headers=AUTH, json=[])).status == 400
            assert not workspace.snapshot()["jobs"]
            edit = dict(add, action="edit", fields={"port": 9922}, revision=run["revision"])
            reply = await browser.post("/api/hosts", headers=AUTH, json=edit)
            assert (await reply.json())[-1]["port"] == 9922
            remove = dict(edit, action="remove", fields={}, revision=workspace.snapshot()["revision"])
            reply = await browser.post("/api/hosts", headers=AUTH, json=remove)
            assert len(await reply.json()) == 2

    asyncio.run(exercise())


def test_ambiguous_and_oversize_requests_never_dispatch(workspace, tmp_path):
    async def exercise():
        async with client(workspace) as browser:
            headers = AUTH | {"Content-Type": "application/json"}
            revision = workspace.snapshot()["revision"]
            payload = '{"kind":"doctor","hosts":["first"],"hosts":"all","revision":"' + revision + '"}'
            response = await browser.post("/api/jobs", headers=headers, data=payload)
            assert response.status == 400 and "duplicate" in (await response.json())["error"]
            host = (
                '{"action":"edit","name":"first","fields":{"ssh":"original","ssh":"unexpected"},'
                '"revision":"' + revision + '"}'
            )
            assert (await browser.post("/api/hosts", headers=headers, data=host)).status == 400
            large = await browser.post("/api/jobs", headers=headers, data=" " * 70000)
            assert large.status == 413 and large.headers["Cache-Control"] == "no-store"
            assert workspace.snapshot()["revision"] == revision
            assert not workspace.snapshot()["jobs"] and not (tmp_path / "ssh.calls").exists()

    asyncio.run(exercise())


def test_api_shares_controls_and_logs_with_detached_workers(workspace, tmp_path):
    (tmp_path / "hold").touch()
    (tmp_path / "offline").touch()

    async def exercise():
        async with client(workspace) as browser:
            run = {"kind": "doctor", "hosts": "all", "revision": workspace.snapshot()["revision"]}
            response = await browser.post("/api/jobs", headers=AUTH, json=run)
            assert response.status == 201
            first, second = await response.json()

            async def control(job, action):
                url = f"/api/jobs/{job['id']}/{action}"
                answer = await browser.post(url, json={}, headers=AUTH)
                assert answer.status == 200
                return await answer.json()

            assert (await control(second, "pause"))["status"] == "paused"
            assert (await control(second, "resume"))["status"] == "queued"
            assert (await control(second, "abort"))["status"] == "aborted"
            await asyncio.to_thread(wait_for, workspace, first["id"], "blocked")
            issues = f"/api/jobs/{first['id']}/issues"
            assert (await browser.get(issues)).status == 401
            assert await (await browser.get(issues, headers=AUTH)).json() == []
            assert (await browser.get("/api/jobs/unknown/issues", headers=AUTH)).status == 400
            logs = f"/api/jobs/{first['id']}/logs"
            page = await (await browser.get(logs, headers=AUTH)).json()
            assert "fixture offline" in page["text"]
            before = await browser.get(f"{logs}?before=8", headers=AUTH)
            assert (await before.json())["end"] == 8
            assert (await browser.get(f"{logs}?before=-1", headers=AUTH)).status == 400
            assert (await browser.get(f"{logs}?after=1&before=9", headers=AUTH)).status == 400
            retry = await control(first, "retry")
            assert retry["retry_of"] == first["id"]
            await asyncio.to_thread(wait_for, workspace, retry["id"], "blocked")

    asyncio.run(exercise())
