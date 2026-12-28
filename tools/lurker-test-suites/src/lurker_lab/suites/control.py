"""Cooperative host control bound to a frozen plan and its original worker claim."""

import time
from hashlib import sha256
from pathlib import Path

from lurker_lab.common.commands import utc_now
from lurker_lab.common.records import (
    atomic_json,
    bounded_regular_file,
    json_bytes,
    load_json,
    read_json,
)
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.collection_lock import collection_lock

from .abort import (
    notification_args,
    stop_requested,
    stopping,
    worker_marker,
    worker_request,
)
from .schema import timestamp

ACTIONS = ("pause", "resume", "abort")


def command(launch, plan, host):
    if plan.get("schema") != 3 or host not in plan.get("hosts", ()):
        return None
    try:
        record = load_json(bounded_regular_file(launch / host / "control.json", 1024))
    except FileNotFoundError:
        return None
    if (
        not isinstance(record, dict)
        or record.get("host") != host
        or record.get("round") != plan["round"]
        or record.get("plan_sha256") != sha256(json_bytes(plan)).hexdigest()
        or record.get("action") not in ACTIONS
        or type(record.get("generation")) is not int
        or record["generation"] < 1
    ):
        raise ValueError("The control belongs to a different host or plan.")
    return record


def request_action(launch, plan, host, action):
    """Order requests with launch intent. Abort is irreversible even after a restart."""
    if (
        plan["schema"] != 3
        or plan["round"] != launch.parent.name
        or host not in plan["hosts"]
        or action not in ACTIONS
    ):
        raise ValueError("Unknown host, plan or control.")
    with collection_lock(launch / ".dispatch", wait=True):
        previous = command(launch, plan, host)
        if stopping(launch, plan) or (previous and previous["action"] == "abort"):
            raise ValueError("This job is already stopping.")
        if (launch.parent / "collection" / (host + ".json")).exists():
            raise ValueError("This host has already finished.")
        record = {
            "round": plan["round"],
            "host": host,
            "plan_sha256": sha256(json_bytes(plan)).hexdigest(),
            "action": action,
            "generation": previous["generation"] + 1 if previous else 1,
        }
        atomic_json(private_directory(launch / host) / "control.json", record)
        return record


def host_stopping(launch, plan, host):
    return stopping(launch, plan) or (command(launch, plan, host) or {}).get("action") == "abort"


def claim_dispatch(local, plan, claim):
    """A pause before launch never starts a remote worker. Release the guard while waiting."""
    launch = local.parent
    intent = local / "launch-intent.json"
    while True:
        with collection_lock(launch / ".dispatch", wait=True):
            if intent.exists():
                raise ValueError("uncertain original launch, refusing a second QA worker")
            if host_stopping(launch, plan, local.name):
                return False
            if timestamp(plan["deadline"]) <= utc_now():
                raise ValueError("round deadline expired before launch")
            control = command(launch, plan, local.name)
            if not control or control["action"] != "pause":
                atomic_json(intent, claim)
                return True
            ack = local / "held.json"
            if not ack.exists() or read_json(ack) != control:
                atomic_json(ack, control)
        time.sleep(1)


def pause_worker(job, request_sha256, tools_sha256, plan_sha256, host, generation, action):
    """Apply only the newest authenticated pause or resume, including after SSH retries."""
    if action not in ("pause", "resume") or type(generation) is not int or generation < 1:
        raise ValueError("Invalid worker control.")
    job = Path(job)
    if job.is_symlink() or not job.is_dir():
        return False
    private_directory(job)
    request = worker_request(job, request_sha256, tools_sha256, plan_sha256, host)
    record = worker_marker(request) | {"generation": generation, "action": action}
    with collection_lock(job / ".control", wait=True):
        path = job / "pause.json"
        if path.exists():
            prior = load_json(bounded_regular_file(path, 1024))
            if not worker_marker(request).items() <= prior.items():
                raise ValueError("Control does not match the original worker.")
            if prior["generation"] >= generation:
                return prior == record
        atomic_json(path, record)
    return True


PAUSE = """
import hashlib, json, pathlib, sys
tools, digest, job, request, plan, host, generation, action = sys.argv[1:]
if hashlib.sha256(pathlib.Path(tools).read_bytes()).hexdigest() != digest:
    raise ValueError("The worker tools changed.")
sys.path.insert(0, tools)
from lurker_lab.suites.control import pause_worker
print(json.dumps(pause_worker(job, request, digest, plan, host, int(generation), action)))
"""


def deliver_pause(transport, request, envelope, local, plan):
    control = command(local.parent, plan, transport.host.id)
    if not control or control["action"] == "abort":
        return
    receipt = local / "control-sent.json"
    if receipt.exists() and read_json(receipt) == control:
        return
    args = notification_args(transport, request, envelope, local)
    if request["plan_sha256"] != control["plan_sha256"]:
        raise ValueError("The original plan changed.")
    args.extend((str(control["generation"]), control["action"]))
    if load_json(transport.python(request["python"], PAUSE, args, timeout=30).stdout) is True:
        atomic_json(receipt, control)


def case_boundary(job, request, row, deadline, progress):
    """Finish active cases. Never hold restoration or extend a frozen deadline."""
    acknowledged = None
    while True:
        if stop_requested(job, request):
            return True
        if row["id"] == "B06":
            return False
        try:
            control = load_json(bounded_regular_file(job / "pause.json", 1024))
        except FileNotFoundError:
            return False
        if (
            not isinstance(control, dict)
            or not worker_marker(request).items() <= control.items()
            or control.get("action") != "pause"
        ):
            return False
        if timestamp(deadline) <= utc_now():
            return True
        if acknowledged != control["generation"]:
            acknowledged = control["generation"]
            progress(row["key"], paused=acknowledged)
        time.sleep(1)
