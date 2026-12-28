"""Loopback-only HTTP client for a single command center workspace."""

import asyncio
import secrets
from pathlib import Path

from aiohttp import web

from lurker_env.common.records import load_json

from .jobs import Center

DIST = Path(__file__).resolve().parents[1] / "web" / "dist"
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


async def body(request, *required, optional=()):
    if request.content_type != "application/json":
        raise ValueError("Expected a JSON request")
    # Accept each setting exactly once, including nested host fields.
    data = load_json(await request.read())
    if (
        not isinstance(data, dict)
        or not set(required) <= data.keys()
        or data.keys() - set(required) - set(optional)
    ):
        raise ValueError("Missing or unexpected fields")
    for key in ("action", "revision", "name", "kind"):
        if key in data and not isinstance(data[key], str):
            raise ValueError(f"Invalid {key}")
    return data


def application(center, token, dist=DIST):
    if not (dist / "index.html").is_file():
        raise ValueError(
            "Build the web app with npm --prefix tools/lurker-env/src/web ci "
            "and npm --prefix tools/lurker-env/src/web run build"
        )
    bearer = f"Bearer {token}".encode()

    @web.middleware
    async def protect(request, handler):
        port = request.transport.get_extra_info("sockname")[1]
        authority = "127.0.0.1" + (f":{port}" if port != 80 else "")
        if request.headers.getall("Host", []) != [authority] or (
            "Origin" in request.headers and request.headers.getall("Origin") != [f"http://{authority}"]
        ):
            return web.json_response({"error": "Invalid host or origin"}, status=403, headers=HEADERS)
        if handler not in (index, asset):
            auth = request.headers.getall("Authorization", [])
            if len(auth) != 1 or not secrets.compare_digest(auth[0].encode(), bearer):
                return web.json_response(
                    {"error": "Open the current link printed by Lurker Env."}, status=401, headers=HEADERS
                )
        try:
            response = await handler(request)
        except web.HTTPException as error:
            response = web.json_response({"error": error.reason}, status=error.status)
        except (ValueError, LookupError) as error:
            response = web.json_response({"error": str(error)}, status=400)
        except (OSError, RuntimeError) as error:
            response = web.json_response({"error": str(error)}, status=409)
        response.headers.update(HEADERS)
        return response

    async def index(request):
        return web.FileResponse(dist / "index.html")

    async def asset(request):
        path = dist / "assets" / request.match_info["name"]
        if (
            path.suffix not in {".js", ".css", ".woff2", ".svg", ".png"}
            or path.is_symlink()
            or not path.is_file()
        ):
            raise web.HTTPNotFound()
        return web.FileResponse(path)

    async def state(request):
        return web.json_response(await asyncio.to_thread(center.snapshot))

    async def hosts(request):
        data = await body(request, "action", "name", "revision", optional=("fields",))
        fields = data.get("fields", {})
        if not isinstance(fields, dict):
            raise ValueError("Invalid host settings")
        rows = await asyncio.to_thread(
            center.update_host, data["action"], data["name"], fields, expected=data["revision"]
        )
        return web.json_response(rows)

    async def submit(request):
        data = await body(request, "kind", "hosts", "revision", optional=("upgrade",))
        rows = await asyncio.to_thread(
            center.submit,
            data["kind"],
            data["hosts"],
            upgrade=data.get("upgrade", False),
            expected=data["revision"],
        )
        return web.json_response(rows, status=201)

    async def control(request):
        await body(request)
        row = await asyncio.to_thread(center.control, request.match_info["job"], request.match_info["action"])
        return web.json_response(row)

    async def issues(request):
        return web.json_response(await asyncio.to_thread(center.issues, request.match_info["job"]))

    async def logs(request):
        if len(request.query) > 1 or request.query.keys() - {"before", "after"}:
            raise ValueError("Invalid log query")
        offsets = {name: int(value) for name, value in request.query.items()}
        return web.json_response(await asyncio.to_thread(center.logs, request.match_info["job"], **offsets))

    app = web.Application(middlewares=[protect], client_max_size=64 * 1024)
    app.router.add_get("/", index)
    app.router.add_get("/assets/{name:[a-zA-Z0-9_.-]+}", asset)
    app.router.add_get("/api/state", state)
    app.router.add_post("/api/hosts", hosts)
    app.router.add_post("/api/jobs", submit)
    app.router.add_post("/api/jobs/{job}/{action:pause|resume|retry|abort|reconnect}", control)
    app.router.add_get("/api/jobs/{job}/logs", logs)
    app.router.add_get("/api/jobs/{job}/issues", issues)
    return app


async def serve(args):
    if not 0 <= args.port <= 65535:
        raise ValueError("Port must be between 0 and 65535")
    center = Center(args.config, repo=args.repo, commit=args.commit)
    center.site()
    token = secrets.token_urlsafe(32)
    runner = web.AppRunner(application(center, token), access_log=None)
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", args.port).start()
        port = runner.addresses[0][1]
        print("Open this private link in a local browser. Press Ctrl+C to close the web server.")
        print(f"http://127.0.0.1:{port}/#token={token}", flush=True)
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


def launch(args):
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass
    return 0
