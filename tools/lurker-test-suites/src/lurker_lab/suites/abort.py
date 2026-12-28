"""Stop only the worker that owns the original package round."""

from hashlib import sha256
from pathlib import Path

from lurker_lab.common.records import atomic_json, bounded_regular_file, json_bytes, load_json, read_json


def worker_marker(request):
    return dict(schema=1, round=request["round"], host=request["host"]["id"],
                plan_sha256=request["plan_sha256"], token=request["token"])


def stop_requested(job, request):
    try:
        marker = load_json(bounded_regular_file(Path(job) / "abort.json", 1024))
    except (OSError, ValueError):
        return False
    return marker == worker_marker(request)


def worker_request(job, request_sha256, tools_sha256, plan_sha256, host):
    """Match the original host dispatch before abort or recovery."""
    raw = bounded_regular_file(job / "request.json", 1024 * 1024)
    request = load_json(raw)
    claim = load_json(bounded_regular_file(job / "claim.json", 1024))
    if (sha256(raw).hexdigest() != request_sha256 or request["tools_sha256"] != tools_sha256
            or request["round"] != job.name or request["plan_sha256"] != plan_sha256
            or request["host"]["id"] != host or request["identity"]["host_id"] != host
            or claim != dict(token=request["token"], request_sha256=request_sha256,
                             tools_sha256=tools_sha256, module="lurker_lab.suites.worker")):
        raise ValueError("The request differs from the worker claim.")
    return request


def stop_worker(job, request_sha256, tools_sha256, plan_sha256, host):
    """Check the original claim on the host. Never use a process name or PID."""
    from lurker_lab.common.source import private_directory

    job = Path(job)
    if not job.is_dir() or job.is_symlink():
        return False
    private_directory(job)
    request = worker_request(job, request_sha256, tools_sha256, plan_sha256, host)
    if not stop_requested(job, request):
        atomic_json(job / "abort.json", worker_marker(request))
    return True


STOP = """
import hashlib, json, pathlib, sys
tools, digest, job, request, plan, host = sys.argv[1:]
if hashlib.sha256(pathlib.Path(tools).read_bytes()).hexdigest() != digest:
    raise ValueError("The worker tools changed.")
sys.path.insert(0, tools)
from lurker_lab.suites.abort import stop_worker
print(json.dumps(stop_worker(job, request, digest, plan, host)))
"""


def stopping(launch, plan):
    if plan.get("schema") != 3:
        return False
    try:
        marker = load_json(bounded_regular_file(launch / "abort.json", 1024))
    except FileNotFoundError:
        return False
    if marker != dict(schema=1, round=plan["round"], plan_sha256=sha256(json_bytes(plan)).hexdigest()):
        raise ValueError("The stop request belongs to a different round.")
    return True


def notification_args(transport, request, envelope, local):
    claim = {"request_sha256": envelope["request_sha256"]}
    if (request["host"]["id"] != transport.host.id or request["round"] != local.parent.parent.name
            or sha256(json_bytes(request)).hexdigest() != claim["request_sha256"]
            or read_json(local / "launch-intent.json") != claim):
        raise ValueError("The control request differs from the original launch.")
    return [request["tools_path"], request["tools_sha256"], envelope["job_root"],
            claim["request_sha256"], request["plan_sha256"], transport.host.id]


def notify(transport, request, envelope, local):
    """Send at most one confirmed request per host. A repeated delivery is harmless."""
    claim = {"request_sha256": envelope["request_sha256"]}
    receipt = local / "abort-sent.json"
    if receipt.exists() and read_json(receipt) == claim:
        return
    args = notification_args(transport, request, envelope, local)
    if load_json(transport.python(request["python"], STOP, args, timeout=30).stdout) is True:
        atomic_json(receipt, claim)


def release_idle(local, transport, identity, plan):
    """A launch intent prevents release even if the SSH reply was lost."""
    from lurker_lab.common.lock import HostLock
    from lurker_lab.common.transport.guest_reboot import owner_record

    if (local / "launch-intent.json").exists():
        raise ValueError("Cannot release a dispatched worker lock.")
    if (local / "owner.json").exists():
        claim = read_json(local / "owner.json")
        if claim["round"] != plan["round"] or claim["identity"] != identity.record():
            raise ValueError("The host changed before launch.")
        lock = HostLock(transport, identity, claim["token"], plan["round"])
        owner = lock.inspect()
        if owner is not None:
            if owner != owner_record(identity, claim["token"], plan["round"]):
                raise ValueError("Another operation owns this lock.")
            lock.release()
    state = {"status": "aborted", "lock_retained": False}
    atomic_json(local / "state.json", state)
    return state


def send_stop(root, site, name, plan_sha256):
    """Notify one existing worker. Never launch an unstarted host or replace an uncertain claim."""
    from lurker_lab.common.transport.ssh import SSH, RemoteError

    local = root / "launch" / name
    if not (local / "launch-intent.json").exists() or (root / "collection" / (name + ".json")).exists():
        return True
    try:
        request = read_json(local / "request.json")
        if request["plan_sha256"] != plan_sha256:
            raise ValueError("The original plan changed.")
        notify(SSH(site.hosts[name]), request, read_json(local / "dispatch.json"), local)
        return (local / "abort-sent.json").is_file()
    except (OSError, ValueError, KeyError, RemoteError):
        # The collector checks the original worker and retries unconfirmed requests.
        return False


def abort_round(root, site):
    """Record the stop before waiting for the original coordinator to finish."""
    from concurrent.futures import ThreadPoolExecutor
    from lurker_lab.common.transport.collection_lock import collection_lock
    from .coordinator import _collect_round
    from .frozen import verify_archive
    from .reports.publication import replay_snapshot, revisions
    from .schema import PRODUCT_PRESENTATIONS
    from .retention import release_packages

    frozen = verify_archive(root)
    plan, launch = frozen["plan"], root / "launch"
    if plan["schema"] != 3 or root.name != plan["round"] or frozen["presentation"]["schema"] not in PRODUCT_PRESENTATIONS:
        raise ValueError("Abort requires an installed product round.")
    with collection_lock(launch / ".dispatch", wait=True):
        if not stopping(launch, plan):
            prior = revisions(root)
            if prior:
                snapshot = read_json(root / "reports" / str(prior[-1]) / "snapshot.json")
                if all(item["transfer"] == "verified" for item in snapshot["inputs"]):
                    raise ValueError("This round has already finished.")
            atomic_json(launch / "abort.json", dict(schema=1, round=plan["round"], plan_sha256=frozen["plan_sha256"]))
    print("stopping_round=" + root.name, flush=True)

    def send(name):
        if not send_stop(root, site, name, frozen["plan_sha256"]):
            print(name + " stop request awaits confirmation", flush=True)

    version = load_json(frozen["files"]["tools.json"])
    if "suites/abort.py" in version["files"]:
        with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
            list(pool.map(send, plan["hosts"]))
    with collection_lock(launch, wait=True):
        prior = revisions(root)
        if prior and read_json(root / "reports" / str(prior[-1]) / "snapshot.json").get("interrupted"):
            return replay_snapshot(root)
        result = _collect_round(root, site, wait=True, resume_only=True)
        release_packages(root, site, result["revision"])
        return result
