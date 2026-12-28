"""Read the coordinator's durable records, including jobs started by the original CLI."""

import codecs
import os
import re
import stat
import time
from functools import lru_cache

from ..common import control
from ..common.console import clean
from ..common.inventory import HOST_IDS, ordered_hosts
from ..common.records import bounded_regular_file, load_json
from ..common.retention import archives
from ..common.transport.collection_lock import collecting
from ..common.transport.jobs import MODULE
from ..engine.plan import build_base, read_metadata

OPERATION = re.compile(r"build-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}")
STAGE_LOG = re.compile(r"[a-z0-9-]+\.txt")
FINISHED = {"PASS", "FAIL", "ERROR", "BLOCKED", "ABORTED"}
LOG_PAGE = 64 * 1024


def operation_root(site, operation):
    if not isinstance(operation, str) or not OPERATION.fullmatch(operation):
        raise ValueError("Invalid Build operation")
    parent = build_base(site)
    root = parent / operation
    if parent.is_symlink() or root.is_symlink() or not root.is_dir():
        raise ValueError("Unknown Build operation")
    return root


def locate(site, job):
    if not isinstance(job, str):
        raise TypeError("Invalid job ID")
    operation, _, name = job.partition(":")
    root = operation_root(site, operation)
    metadata = read_metadata(root)
    if name not in HOST_IDS or name not in metadata["hosts"]:
        raise ValueError("Unknown Build job")
    return root, metadata, name


def host_folder(root, name):
    folder = root / "hosts" / name
    if folder.parent.is_symlink() or folder.is_symlink():
        raise ValueError("Invalid job directory")
    return folder


def optional(path, limit=65536):
    try:
        return load_json(bounded_regular_file(path, limit))
    except FileNotFoundError:
        return {}


def progress(state, result, controls, host):
    current, total = state.get("current"), state.get("total")
    if result:
        stages = result.get("stages", [])
        planned = controls or ("B04", "B05")
        total = sum(host != "macos" or name not in {"B05", "R05"} for name in planned)
        current = sum(stage["status"] == "PASS" for stage in stages)
        if result["status"] == "PASS":
            current = total
    if type(current) is int and type(total) is int and 0 <= current <= total and total > 0:
        return current, total
    return None, None


def live_status(folder, state):
    status = state.get("status", "QUEUED")
    if status in {"WAITING", "CHECKED"}:
        status = "QUEUED"
    request = control.read(folder)
    if request:
        if request["action"] == "abort":
            return "ABORTING"
        acknowledged = control.read(folder, control.ACK) == request
        if request["action"] == "pause":
            return "PAUSED" if acknowledged else "PAUSING"
        if not acknowledged:
            return "RESUMING"
    return status


def describe_job(root, plan, name, owner, published, configured):
    folder = host_folder(root, name)
    state = optional(folder / "state.json")
    dispatch = optional(folder / "progress.json")
    # On recollection a previous report may still be on disk until publication.
    current_run = owner and state.get("status") not in FINISHED
    result = {} if current_run else published.get(name, {})
    if not result and owner and state.get("status") in FINISHED:
        result = optional(folder / "collected.json", 32 * 1024**2) or dispatch.get("blocked", {})
        result = result | {"status": state["status"]}
    status = result.get("status")
    if status not in FINISHED:
        status = live_status(folder, state) if owner else "INTERRUPTED"
    uncertain = bool(
        dispatch.get("lock")
        or result.get("lock_retained")
        or result.get("collection_error")
        or (dispatch.get("intent") and not (folder / "collected.json").is_file())
    )
    active = owner and status not in FINISHED
    actions = []
    if active:
        if plan.get("worker_module") == MODULE and status != "ABORTING":
            actions = ["resume" if status in {"PAUSED", "PAUSING"} else "pause", "abort"]
    elif (uncertain or status == "INTERRUPTED") and not owner and configured:
        actions.append("collect")
    if not active and not uncertain and status in FINISHED - {"PASS"} and configured:
        actions.append("retry")

    kind = "validate" if plan["controls"] else "build"
    current, total = progress(state, result, plan["controls"], name)
    problem = "\n".join(filter(None, [result.get("problem"), result.get("collection_error")]))
    detail = state.get("detail") or ("Waiting for a worker" if active else status.title())
    if active and "worker_module" not in plan:
        status = "RUNNING"
        detail = "Observing an older worker. Live controls are unavailable."
    if result.get("lock_retained"):
        problem += "\nHost lock retained. Check the original worker before retrying."
    if status == "INTERRUPTED":
        detail = "Coordinator stopped. Collect the original operation to check its workers."
    elif status == "PASS":
        detail = "Source checks passed" if kind == "validate" else "Package verified"
    elif status in FINISHED and not problem:
        problem = detail
    package = result.get("package") or {}
    return {
        "id": f"{root.name}:{name}",
        "operation": root.name,
        "host": name,
        "ssh": plan["hosts"][name]["ssh"],
        "kind": kind,
        "commit": plan["product"]["commit"],
        "version": plan["version"],
        "created": plan["created"],
        "updated": state.get("updated"),
        "status": status,
        "active": active,
        "uncertain": uncertain,
        "actions": actions,
        "current": current,
        "total": total,
        "retry_of": plan.get("retry_of"),
        "detail": clean(detail)[:512],
        "problem": clean(problem).strip()[:4096],
        "package": clean(package.get("path", ""))[:512],
    }


@lru_cache(maxsize=256)
def _published(path, names, stamp):
    """Cache only summary fields. Full reports can contain megabytes of command evidence."""
    results = load_json(bounded_regular_file(path, 64 * 1024**2))
    if results.get("operation") != path.parent.name or results["hosts"].keys() != set(names):
        raise ValueError("Build results differ from the frozen plan")
    summaries = {}
    for name, item in results["hosts"].items():
        if item["status"] not in FINISHED:
            raise ValueError("Invalid published Build status")
        summaries[name] = {
            "status": item["status"],
            "lock_retained": bool(item.get("lock_retained")),
            "collection_error": (item.get("collection_error") or "")[:4096],
            "problem": (item.get("problem") or "")[:4096],
            "package": {"path": (item.get("package") or {}).get("path", "")[:512]},
            "stages": [{"status": stage["status"]} for stage in item.get("stages", ())],
        }
    return summaries


def operation_jobs(site, root, plan):
    owner = collecting(root)
    names = tuple(ordered_hosts(plan["hosts"]))
    path = root / "results.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        published = {}
    else:
        # Recollection publishes by atomic replacement. Also detect in-place edits.
        stamp = (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)
        published = _published(path, names, stamp)
    return [describe_job(root, plan, name, owner, published, name in site.hosts) for name in names]


def jobs(site):
    items, warnings = [], []
    for root in reversed(archives(build_base(site), "build")):
        try:
            items.extend(operation_jobs(site, root, read_metadata(root)))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
            # A damaged or concurrently expired archive cannot hide other jobs.
            if root.exists():
                warnings.append(f"{root.name}  {clean(error)[:240]}")
    return sorted(items, key=lambda job: job["created"], reverse=True), warnings


def log_page(site, job, name="host.log", before=None):
    """Read one bounded page, counting backwards from a byte offset or the live tail."""
    root, _, host = locate(site, job)
    folder = host_folder(root, host)
    logs = folder / "logs"
    files = ["host.log"]
    if logs.is_dir() and not logs.is_symlink():
        files.extend(
            sorted(
                p.name
                for p in logs.iterdir()
                if STAGE_LOG.fullmatch(p.name) and not p.is_symlink() and p.is_file()
            )
        )
    if name not in files or (before is not None and (type(before) is not int or before < 0)):
        raise ValueError("Invalid log or offset")
    path = (folder if name == "host.log" else logs) / name
    return _read_page(path, before=before) | {"files": files, "name": name}


def follow(site, job):
    """Start at the latest page, then drain appends even if one poll spans many pages."""
    root, _, host = locate(site, job)
    offset = None
    while True:
        folder = host_folder(root, host)
        # Check before reading so a final append cannot be lost on coordinator exit.
        running = collecting(root) and optional(folder / "state.json").get("status") not in FINISHED
        page = _read_page(folder / "host.log", offset=offset)
        if offset is None or page["text"]:
            yield page
        offset = page["end"]
        if offset < page["size"]:
            continue
        if not running:
            return
        time.sleep(0.5)


def _read_page(path, *, before=None, offset=None):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"start": 0, "end": 0, "size": 0, "text": ""}
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Invalid log file")
        size = info.st_size
        if offset is None:
            end = size if before is None else min(size, before)
            start = max(0, end - LOG_PAGE)
        else:
            start = offset if offset <= size else 0
            end = min(size, start + LOG_PAGE)
        stream.seek(start)
        data = stream.read(end - start)
    if offset is None and start:
        # Leave a partial UTF-8 character for the previous page.
        while data and data[0] & 0xC0 == 0x80 and len(data) > LOG_PAGE - 3:
            data, start = data[1:], start + 1
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    text = decoder.decode(data, final=offset is None or end == size)
    # A forward page can stop mid-character. Reread those bytes with the next chunk.
    end -= len(decoder.getstate()[0])
    return {"start": start, "end": end, "size": size, "text": clean(text)}
