"""Dispatch one native Build and resume the same worker after SSH loss."""

from contextlib import suppress
import json
from pathlib import Path
import re
import secrets
import sys
import time

from lurker_build.common.dependencies import check_release
from lurker_build.common import console, control
from lurker_build.common.log_collection import HostLogs
from lurker_build.common.layout import build_directory
from lurker_build.common.retention import attempt as try_cleanup, discard_scratch
from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common.interpreter import resolve
from lurker_build.common.transport.jobs import LEGACY_MODULE, MODULE, remote_job
from lurker_build.common.lock import HostLock, availability
from lurker_build.common.checks.physical_mac import hardware_problem
from lurker_build.common.transport.polling import poll
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import private_directory, transfer_file
from lurker_build.common.transport.ssh import SSH, RemoteCommandError, RemoteError, identify
from lurker_build.common.validation import timestamp
from .abort_recovery import recover, recoverable
from .collect import collect
from .retire import retire
from .stage import BuildStopped, redact


FREE = """
from pathlib import Path
import shutil, sys
path = Path(sys.argv[1])
while not path.exists():
    path = path.parent
print(shutil.disk_usage(path).free)
"""


def notice(name, message):
    if console.active():
        if name in console.active().rows:
            console.active().progress(name, message)
        else:
            console.active().note("INFO", message)
        return
    # A closed console must not affect collection or the saved verdict.
    with suppress(OSError, ValueError):
        sys.stderr.write(f"{utc_text(utc_now())}  {name:<13} {message}\n")


def request_for(plan, name, identity, work, python, token):
    request = {key: plan[key] for key in ("schema", "operation", "product", "lockfile_sha256",
                                          "assets", "dependencies", "version", "deadline", "controls")}
    if name not in plan["targets"]:
        raise BuildStopped("BLOCKED", f"No target profile for {name} at the selected revision")
    request["target"] = plan["targets"][name]
    try:
        check_release(request["target"], identity)
    except ValueError as error:
        raise BuildStopped("BLOCKED", str(error)) from error
    tools = plan["tools"]
    return dict(request, token=token, host=plan["hosts"][name], identity=identity.record(), python=python,
                tools_path=str(work / (tools["sha256"] + ".zip")), tools_sha256=tools["sha256"],
                tools_commit=tools["commit"], bundle=str(work / (plan["product"]["sha256"] + ".bundle")))


def dispatch(root, plan, host, identity):
    folder = private_directory(root / "hosts" / host.id)
    request_path = folder / "request.json"
    progress = folder / "progress.json"
    receipt = folder / "terminal.json"
    state = read_json(progress) if progress.exists() else dict(attempts=0, intent=False, lock=False)
    roots = host.resolved_roots(identity.home)
    work = Path(roots["work_root"]) / plan["operation"]
    job = build_directory(roots, plan["operation"])
    transport = SSH(host)
    cutoff = plan.get("collect_until", plan["deadline"])
    deadline = time.monotonic() + (timestamp(cutoff) - utc_now()).total_seconds()
    transport.deadline = deadline
    last = None
    logs = None

    def report(message):
        nonlocal last
        if message != last:
            notice(host.id, message)
            last = message

    report(f"{'Collecting' if 'collect_until' in plan else 'Dispatching'}  deadline {cutoff}")

    def timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BuildStopped("ERROR", "Build deadline expired")
        return min(remaining, 300)

    def save(**values):
        state.update(values)
        atomic_json(progress, state)

    local = control.Control(folder)
    requested = None

    def gate():
        if local.checkpoint(timeout) == "abort":
            raise BuildStopped("ABORTED", "Aborted before worker launch")

    def attempt():
        nonlocal logs, requested
        requested = control.read(folder)
        if not state["intent"] and not state["lock"] and "collect_until" not in plan:
            gate()
        if "collect_until" in plan and not state["intent"] and not state.get("digest"):
            raise ValueError("collection cannot launch a Build")
        save(attempts=state["attempts"] + 1)
        if identify(transport) != identity:
            raise BuildStopped("BLOCKED", "native machine changed before dispatch or recovery")
        problem = hardware_problem(transport, host, identity)
        if problem:
            raise BuildStopped("BLOCKED", problem)
        save(last_contact=utc_text(utc_now()))
        if request_path.exists():
            request = read_json(request_path)
            if (request != request_for(plan, host.id, identity, work, request["python"], request["token"])
                    or state.get("digest", sha256_file(request_path)) != sha256_file(request_path)):
                raise ValueError("saved Build request or native identity changed")
        else:
            if state.get("digest"):
                raise ValueError("original Build request unavailable")
            python = resolve(transport)["python"]
            if not python:
                raise BuildStopped("BLOCKED", "Python 3.11 or later required")
            request = request_for(plan, host.id, identity, work, python, secrets.token_hex(16))
            atomic_json(request_path, request)
        save(digest=sha256_file(request_path))
        python = request["python"]
        if console.active() and logs is None:
            logs = HostLogs(console.active(), host.id, transport, python, job)

        module = plan.get("worker_module", LEGACY_MODULE) if "collect_until" in plan else MODULE

        def remote(action, *args):
            return remote_job(transport, python, request["tools_path"], request["tools_sha256"], action,
                              str(job), *args, state["digest"], module, timeout=min(60, timeout()))

        if state["intent"]:
            if module == MODULE and requested and requested != control.read(folder, control.ACK):
                observed = remote("control", json.dumps(requested))
            else:
                observed = remote("observe-claim")
        elif "collect_until" in plan:
            # The request digest precedes lock acquisition. Launch intent precedes any worker.
            lock = HostLock(transport, identity, request["token"], plan["operation"])
            owner = lock.inspect()
            if owner is not None:
                if owner["token"] != request["token"] or owner["operation"] != plan["operation"]:
                    raise BuildStopped("BLOCKED", "another operation owns the host lock")
                lock.release()
            state.pop("blocked", None)
            save(lock=False)
            raise BuildStopped("ERROR", "Build interrupted before worker launch")
        else:
            required = plan["product"]["bytes"] + plan["tools"]["bytes"] + request_path.stat().st_size
            free = int(transport.python(python, FREE, [str(work)]).stdout)
            if free < required:
                raise BuildStopped("BLOCKED", f"Insufficient storage at {work}, need {required} bytes, have {free}")
            lock = HostLock(transport, identity, request["token"], plan["operation"])
            # A lost acquire reply leaves ownership unresolved until collection.
            save(lock=True)
            try:
                lock.acquire()
            except RemoteCommandError as error:
                if error.returncode == 73:
                    save(lock=False)
                    status = availability(transport, identity)
                    raise BuildStopped("BLOCKED", status["problem"] or
                                       "The host lock became available after the rejected attempt. Retry this build.") from error
                raise
            remote_request = str(work / (state["digest"] + ".json"))
            try:
                for path, expected in ((root / "tools.zip", request["tools_path"]),
                                       (root / "source.bundle", request["bundle"]),
                                       (request_path, remote_request)):
                    gate()
                    timeout()
                    if transfer_file(transport, python, path, str(work)) != expected:
                        raise ValueError("unexpected Build input path")
                gate()
                timeout()
            except Exception:
                lock.release()
                save(lock=False)
                raise
            save(intent=True)
            observed = remote("launch", remote_request)
        status = observed["status"]
        save(observation=status, last_contact=utc_text(utc_now()))
        if status in ("running", "process-check-pending"):
            if observed.get("ack") and observed["ack"] == requested:
                if requested != control.read(folder, control.ACK):
                    atomic_json(folder / control.ACK, requested)
                    report("Worker " + ("paused" if requested["action"] == "pause" else "resumed"))
            if logs:
                logs.sync()
            progress = observed.get("progress")
            if isinstance(progress, dict) and progress.get("stage") in ("b01", "b02", "b03", "b04", "b05", "r05") and re.fullmatch(
                    r"[a-z0-9-]{1,80}", str(progress.get("command", ""))):
                stage, command = progress["stage"], progress["command"]
                log = progress.get("log")
                if not (isinstance(log, str) and len(log) <= 1024 and log.isprintable()
                        and log.startswith("/") and log.endswith(".log")):
                    log = f"{job}/work/{stage}/{command}/native.log"
                report(f"{stage.upper()} {command}  {log}")
                if console.active():
                    console.active().progress(host.id, progress.get("detail") or
                        ("Build" if stage == "b04" else "Package") + " · " + command.replace("-", " "),
                        current=progress.get("current", 0 if stage == "b04" else 1), total=progress.get("total", 2))
            else:
                report(status)
            return False, None
        if status != "terminal":
            raise ValueError(f"unresolved Build launch or worker ({status}), no relaunch")
        result = observed["result"]
        if result["operation"] != plan["operation"] or result["host"] != host.id:
            raise ValueError("unexpected native Build receipt")
        if receipt.exists():
            if result != read_json(receipt):
                raise ValueError("native Build receipt changed")
        else:
            atomic_json(receipt, result)
        save(lock=result["lock_retained"])
        if logs:
            logs.sync(final=True)
        report("Collecting worker output")
        collect(root, plan, host, job / "output", result, timeout)
        if result["status"] == "PASS" and result.get("package") and "checkout_identity" in result:
            source_root = host.resolved_roots(identity.home)["source_root"]
            retire(transport, request, job, source_root, result, timeout())
            save(scratch="removed")
        atomic_json(folder / "collected.json", result)
        if "collect_until" in plan and recoverable(result):
            lock = HostLock(transport, identity, request["token"], plan["operation"])
            result = recover(transport, lock, request, job, result, roots["temp_root"], timeout())
            save(lock=False, abort_cleanup=result["abort_cleanup"])
        if not result["lock_retained"] and not result.get("retained"):
            scratch = [work]
            if result["status"] == "PASS" and result.get("package"):
                scratch.extend([job / "work", job / "output/evidence"])
            try_cleanup(discard_scratch, transport, python, scratch, min(60, max(1, deadline - time.monotonic())))
        return True, result

    def observe():
        try:
            return attempt()
        except RemoteError as error:
            if not isinstance(error, RemoteCommandError):
                report("SSH interrupted, retrying")
            raise

    try:
        return poll(observe, deadline, now=time.monotonic, sleep=time.sleep,
                    changed=lambda: control.read(folder) != requested)
    except Exception as error:
        problem = redact(str(error)).replace(host.ssh, "[host]")
        if receipt.exists():
            original = read_json(receipt)
            if original["status"] == "FAIL":
                return original | {"collection_error": problem}
        return dict(host=host.id, operation=plan["operation"], stages=[], package=None, lock_retained=state["lock"],
                    status=error.status if isinstance(error, BuildStopped) else "ERROR", problem=problem)
