"""Stop only the worker that owns the original package round."""

from hashlib import sha256
from pathlib import Path

from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json


def worker_marker(request):
    return dict(schema=1, round=request["round"], host=request["host"]["id"],
                plan_sha256=request["plan_sha256"], token=request["token"])


def stop_requested(job, request):
    try:
        marker = load_json(bounded_regular_file(Path(job) / "abort.json", 1024))
    except (OSError, ValueError):
        return False
    return marker == worker_marker(request)


def stop_worker(job, request_sha256, tools_sha256, plan_sha256, host):
    """Check the original claim on the host. Never use a process name or PID."""
    from lurker_lab.common.source import private_directory

    job = Path(job)
    if not job.is_dir() or job.is_symlink():
        return False
    private_directory(job)
    raw = bounded_regular_file(job / "request.json", 1024 * 1024)
    request = load_json(raw)
    claim = load_json(bounded_regular_file(job / "claim.json", 1024))
    if (sha256(raw).hexdigest() != request_sha256 or request["tools_sha256"] != tools_sha256
            or request["round"] != job.name or request["plan_sha256"] != plan_sha256
            or request["host"]["id"] != host or request["identity"]["host_id"] != host
            or claim != dict(token=request["token"], request_sha256=request_sha256,
                             tools_sha256=tools_sha256, module="lurker_lab.suites.worker")):
        raise ValueError("The stop request differs from the worker claim.")
    if not stop_requested(job, request):
        atomic_json(job / "abort.json", worker_marker(request))
    return True
