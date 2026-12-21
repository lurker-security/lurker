"""Run one scripted desktop window check on a private authenticated X display."""

import argparse
from copy import deepcopy
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.schema import digest, fields, integer, schema
from .x11_input_owner import DesktopInputUnavailable, X11InputOwner


UNIX = {"Linux", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly"}
TOOLS = ("Xvfb", "xauth")


class QueryUnavailable(Exception):
    pass


def application_environment(root, environment):
    # Fontconfig may publish symlinks at startup. Keep transient caches out
    # of the home whose complete contents are compared during user input.
    cache = root / "cache"
    cache.mkdir(mode=0o700)
    return environment | {"XDG_CACHE_HOME": str(cache)}


def storage_timeout(system):
    # OpenBSD checks the filesystem ID and storage ownership at each transition.
    return 900 if system == "OpenBSD" else 300


def run_desktop(request, *, workflow=None):
    fields(request, "schema root binary binary_sha256 uid observer tools environment timeout_seconds")
    schema(request["schema"])
    if workflow is not None and not callable(workflow):
        raise ValueError("desktop workflow must be a fixed script function")
    if platform.system() not in UNIX or os.getuid() == 0 or request["uid"] != os.getuid():
        raise ValueError("desktop check requires its native Unix login user")
    digest(request["binary_sha256"])
    integer(request["timeout_seconds"], 10)
    maximum = storage_timeout(platform.system()) if workflow else 300
    if request["timeout_seconds"] > maximum or set(request["environment"]) - {"PATH", "USER", "LOGNAME"}:
        raise ValueError("desktop check requires a bounded deadline and selected login environment")
    root = Path(request["root"])
    if not root.is_absolute() or not Path(request["binary"]).is_absolute():
        raise ValueError("desktop work and installed binary paths must be absolute")
    private_directory(root.parent)
    root.mkdir(mode=0o700)
    result = {"schema": 1, "scope": "window-lifecycle", "status": "failed", "reason": "desktop-not-observed",
              "observations": {},
              "cleanup": "clean", "retained": [], "processes": [], "queries": []}
    observations = result["observations"]
    if workflow is not None:
        result.update(scope="scripted-input", inputs=[], application_output="discard")

    def finish():
        atomic_json(root / "result.json", result)
        return result

    tools = (*TOOLS, "xdotool") if workflow is not None else TOOLS
    missing = [name for name in tools if not request["tools"].get(name)]
    if missing:
        result.update(status="blocked", reason="desktop-display-prerequisites", missing=missing)
        return finish()
    for record in [request["observer"], *(request["tools"][name] for name in tools)]:
        fields(record, "path sha256")
        digest(record["sha256"])
        try:
            valid = Path(record["path"]).is_absolute() and sha256_file(record["path"]) == record["sha256"]
        except OSError:
            valid = False
        if not valid:
            result.update(status="blocked", reason="desktop-tool-changed")
            return finish()
    socket_directory = Path("/tmp/.X11-unix")
    if not socket_directory.is_dir() or shutil.disk_usage("/tmp").free < 64 * 1024**2:
        result.update(status="blocked", reason="native-x11-temporary-space",
                      global_temporary_free_bytes=shutil.disk_usage("/tmp").free,
                      socket_directory_available=socket_directory.is_dir())
        return finish()
    try:
        binary_matches = sha256_file(request["binary"]) == request["binary_sha256"]
    except OSError:
        binary_matches = False
    if not binary_matches:
        result["reason"] = "desktop-binary-changed"
        return finish()
    for name in ("home", "temporary"):
        (root / name).mkdir(mode=0o700)
    environment = request["environment"] | {
        "HOME": str(root / "home"), "TMPDIR": str(root / "temporary"), "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
        "SLINT_BACKEND": "winit-software", "XDG_SESSION_TYPE": "x11", "WINIT_UNIX_BACKEND": "x11",
        "XAUTHORITY": str(root / "Xauthority")}
    number = next((n for n in range(187, 487) if not Path(f"/tmp/.X{n}-lock").exists()
                   and not Path(f"/tmp/.X11-unix/X{n}").exists()), None)
    if number is None:
        result.update(status="blocked", reason="private-x11-display-unavailable")
        return finish()
    environment["DISPLAY"] = ":" + str(number)
    deadline = time.monotonic() + request["timeout_seconds"]
    children = []
    app = server = None
    input_owner = None
    first_result = None
    window = None
    observer = request["observer"]["path"]

    def spawn(role, argv, *, control=None):
        output = root / (str(len(children)) + "-" + role + ".log")
        error_path = output.with_suffix(".stderr")
        if role == "desktop" and workflow is not None:
            process = subprocess.Popen(argv, cwd=root, env=application_environment(root, environment), close_fds=True,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            output = None
        else:
            with output.open("xb") as log, error_path.open("xb") as errors:
                process = subprocess.Popen(argv, cwd=root, env=environment, close_fds=True,
                                           stdin=subprocess.DEVNULL if control is None else subprocess.PIPE,
                                           stdout=log, stderr=errors)
        record = {"role": role, "pid": process.pid, "signature": None, "signature_tz": "UTC"}
        children.append((process, record, output))
        result["processes"].append(record)
        atomic_json(root / "processes.json", {"schema": 1, "processes": result["processes"]})
        try:
            record["signature"] = process_identity(process.pid, "UTC")
        except (OSError, subprocess.TimeoutExpired):
            pass
        atomic_json(root / "processes.json", {"schema": 1, "processes": result["processes"]})
        return process, output

    def birth(process):
        return next(record for child, record, _ in children if child is process)

    def query(role, argv, *, control=None, timeout=10, cleanup=False):
        remaining = timeout if cleanup else min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise QueryUnavailable("desktop-observation-deadline")
        process, output = spawn(role, argv, control=control)
        try:
            process.communicate(input=control, timeout=remaining)
        except subprocess.TimeoutExpired:
            raise QueryUnavailable("desktop-observer-timeout") from None
        size = output.stat().st_size
        if size > 1024 * 1024 or output.with_suffix(".stderr").stat().st_size > 1024 * 1024:
            raise QueryUnavailable("desktop-observer-output-limit")
        data = output.read_bytes()
        result["queries"].append({"role": role, "exit": process.returncode, "bytes": size, "sha256": sha256_file(output),
                                  "stderr_sha256": sha256_file(output.with_suffix(".stderr"))})
        return process.returncode, data

    try:
        code, _ = query("authorize", [request["tools"]["xauth"]["path"], "-f", environment["XAUTHORITY"]],
                        control=("add " + environment["DISPLAY"] + " MIT-MAGIC-COOKIE-1 " + secrets.token_hex(16) + "\n").encode())
        if code != 0:
            result.update(status="blocked", reason="private-x11-authorization")
            return result
        Path(environment["XAUTHORITY"]).chmod(0o600)
        server, _ = spawn("server", [request["tools"]["Xvfb"]["path"], environment["DISPLAY"], "-screen", "0", "1600x1000x24",
                                     "-nolisten", "tcp", "-auth", environment["XAUTHORITY"], "-noreset"])
        if not birth(server)["signature"]:
            raise QueryUnavailable("desktop-server-birth-unavailable")
        ready_deadline = min(deadline, time.monotonic() + 20)
        while time.monotonic() < ready_deadline and server.poll() is None:
            code, _ = query("display-ready", [observer, "ready"], timeout=min(10, ready_deadline - time.monotonic()))
            if code == 0:
                observations["display_ready"] = True
                break
            time.sleep(0.1)
        if not observations.get("display_ready"):
            result.update(status="blocked", reason="private-x11-startup")
            return result
        app, _ = spawn("desktop", [request["binary"]])
        if not birth(app)["signature"]:
            raise QueryUnavailable("desktop-application-birth-unavailable")
        window_deadline = min(deadline, time.monotonic() + 30)
        while time.monotonic() < window_deadline and app.poll() is None:
            code, data = query("window", [observer, "identity", str(app.pid)], timeout=5)
            value = read_json_bytes(data)
            if code == 0 and value.get("found") is True and value.get("completed") is True:
                window = value
                break
            time.sleep(0.1)
        if window is None:
            result["reason"] = "desktop-window-unavailable"
            return result
        observations.update(window=window, pid_match=window["pid"] == app.pid, software_backend_requested=True)
        # A matching protocol response requires the original event loop to run.
        time.sleep(0.5)
        code, data = query("window-ping", [observer, "ping", str(app.pid)], timeout=5)
        final = read_json_bytes(data)
        if (code != 0 or final != window or final.get("visible") is not True or window["pid"] != app.pid
                or not all(300 <= window[name] <= 4096 for name in ("width", "height"))
                or app.poll() is not None or server.poll() is not None):
            result["reason"] = "desktop-window-changed-or-unresponsive"
            return result
        observations["window_reply"] = final
        if workflow is not None:
            def track_input(process, record):
                children.append((process, record, None))
                result["processes"].append(record)
                atomic_json(root / "processes.json", {"schema": 1, "processes": result["processes"]})

            input_owner = X11InputOwner(application=(app, birth(app)), server=(server, birth(server)),
                                        window=final, tools={name: request["tools"][name] for name in tools},
                                        binary={"path": request["binary"], "sha256": request["binary_sha256"]},
                                        observer=request["observer"], cwd=root, environment=environment,
                                        deadline=deadline, query=query, track=track_input)
            if workflow(input_owner) is not True:
                raise QueryUnavailable("desktop-workflow-incomplete")
        result.update(status="passed", reason="ok")
    except (OSError, ValueError, QueryUnavailable, DesktopInputUnavailable) as error:
        result.update(status="failed", reason=str(error) if isinstance(error, (QueryUnavailable, DesktopInputUnavailable))
                      else "desktop-observation-invalid")
    finally:
        # A journal write may fail after Popen and before spawn returns. Recover
        # the original handles from the in-memory registry before any cleanup.
        app = next((child for child, record, _ in children if record["role"] == "desktop"), app)
        server = next((child for child, record, _ in children if record["role"] == "server"), server)
        def close_owned():
            # No signal is sent to the application. Keep both original app and
            # display while any original input pipe or query remains pending.
            pending_input = input_owner is not None and not input_owner.pump()
            pending_query = pending_input or any(process.poll() is None for process, record, _ in children
                                                if record["role"] not in {"desktop", "server"})
            if app is not None and app.poll() is None and not pending_query:
                try:
                    code, data = query("normal-close", [observer, "close", str(app.pid)], timeout=5, cleanup=True)
                    closed = read_json_bytes(data)
                    observations["normal_close_sent"] = (code == 0 and closed.get("completed") is True
                                                         and (window is None or closed == window))
                    app.wait(timeout=15)
                except (OSError, ValueError, QueryUnavailable, subprocess.TimeoutExpired):
                    observations.setdefault("normal_close_sent", False)
            if app is not None:
                observations["desktop_exit"] = app.poll()
            if (server is not None and server.poll() is None
                    and (app is None or app.poll() is not None and not pending_query)):
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            if app is None:
                for process, record, _ in children:
                    if record['role'] == 'display-ready' and process.poll() is None:
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            break
            result["retained"] = [record for process, record, _ in children if process.poll() is None]
            if input_owner is not None:
                result["inputs"] = deepcopy(input_owner.observations)
                result["states"] = deepcopy(input_owner.states)
                result["input_terminals"] = input_owner.terminals
                if input_owner.features:
                    observations["features"] = list(input_owner.features)
                for record in input_owner.retained:
                    if record["pid"] not in {item["pid"] for item in result["retained"]}:
                        result["retained"].append({"role": "desktop-input", **record})
            if not result["retained"]:
                Path(environment["XAUTHORITY"]).unlink(missing_ok=True)
            clean = (not result["retained"] and not Path(environment["XAUTHORITY"]).exists()
                     and not Path(f"/tmp/.X{number}-lock").exists() and not Path(f"/tmp/.X11-unix/X{number}").exists())
            observations["display_clean"] = clean
            result["cleanup"] = "clean" if clean else "retained"
            if result["status"] == "passed" and (not clean or not observations.get("normal_close_sent") or observations.get("desktop_exit") != 0):
                result.update(status="failed", reason="desktop-normal-close-or-cleanup")
            return pending_input

        pending_input = close_owned()
        finish()
        if pending_input:
            # Publish the first failure before waiting. Keep the owner alive so
            # late private output cannot reach a log or lose its original pipe.
            first_result = deepcopy(result)
            while not input_owner.pump(0.05):
                pass
            close_owned()
            atomic_json(root / "eventual.json", result)
    return first_result if first_result is not None else result


def read_json_bytes(data):
    import json
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("desktop observer did not return an object")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    from .desktop_controls import WORKFLOWS, exercise_controls, exercise_file_form
    from .desktop_files import WORKFLOWS as files
    from .desktop_shredder import WORKFLOW as shredder, exercise_shredder
    parser.add_argument("--controls", choices=(*WORKFLOWS, *files, shredder))
    args = parser.parse_args()
    request = read_json(args.request)

    def controls(owner):
        from lurker_lab.common.records import atomic_bytes

        def save(label, image):
            atomic_bytes(Path(request["root"]) / "frames" / (label + ".png"), image)

        folder = Path(request["root"]).parent / "payload"
        if args.controls == shredder:
            return exercise_shredder(owner, folder, save)
        if args.controls in files:
            return exercise_file_form(owner, args.controls, folder, save)
        images = exercise_controls(owner, save=save, workflow=args.controls)
        return tuple(images) == WORKFLOWS[args.controls]

    result = run_desktop(request, workflow=controls if args.controls else None)
    print(result["status"])
    return {"passed": 0, "failed": 1, "blocked": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
