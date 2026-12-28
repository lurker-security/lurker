"""One detached process per active host, with an inherited exclusive lease."""

import os
import traceback
from pathlib import Path
from types import SimpleNamespace

from lurker_env.common import console
from lurker_env.common.control import Aborted, Gate
from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.transport.ssh import SSH, identify
from lurker_env.environment.cli import execute, run_host

from .batch import RunInputs
from .jobs import KINDS, Center, fingerprint, finish, operation_root, worker_request_exists


def reconnect(site, host, job, root, output):
    manifest = read_json(root / "manifest.json")
    if (
        manifest["operation"] != job["id"]
        or manifest["action"] != "apply"
        or not manifest.get("managed")
        or manifest["hosts"] != [host.id]
    ):
        raise ValueError("The original managed setup manifest is required")
    # Do not wait on the local pause gate. It is the remote worker that must
    # acknowledge controls after its ownership has been established.
    output.progress(host.id, "Reconnecting to the original worker")
    identity = identify(SSH(host))
    record = run_host(site, host, identity, None, root, manifest, observe_only=True)
    if reason := record.get("receipt", {}).get("reason"):
        record["reason"] = reason
    output.record(host.id, record)
    atomic_json(root / "results.json", {"schema": 1, "operation": job["id"], "hosts": {host.id: record}})
    return {"ready": 0, "failed": 1}.get(record["status"], 2)


def perform(site, job, directory):
    (host,) = site.selected(job["host"])
    if fingerprint(host) != job["target_sha256"]:
        return "blocked", "Host changed before launch. Start a new job.", {}
    root = operation_root(site, job)
    args = SimpleNamespace(
        action="apply" if job["kind"] == "setup" else job["kind"],
        json=False,
        output_operation=job["id"],
        resume=None,
        upgrade=job["upgrade"],
        repo=Path(job["repo"]) if job["repo"] else None,
        commit=job["commit"],
    )
    with console.operation(root, KINDS[job["kind"]], [host.id], control=Gate(directory)) as output:
        try:
            if job.get("observe_only"):
                code = reconnect(site, host, job, root, output)
            else:
                console.checkpoint()
                shared = None
                if job["kind"] != "doctor":
                    shared = RunInputs(directory.parent / "runs" / job["run_id"], site.sha256)
                code = execute(args, site, [host], shared=shared)
        except Aborted as error:
            output.record(host.id, {"status": "aborted", "reason": str(error)})
            output.finish()
            return "aborted", str(error), {}
        result = read_json(root / "results.json")["hosts"][host.id]
        output.finish()
        row = output.rows[host.id]
        status = {"ready": "succeeded", "blocked": "blocked", "aborted": "aborted"}.get(
            result["status"], "failed"
        )
        if code and status == "succeeded":
            status = "failed"
        detail = result.get("reason") or row["detail"]
        return (
            status,
            detail,
            {
                "code": code,
                "lock_retained": bool(result.get("lock_retained")),
                "can_reconnect": bool(result.get("can_reconnect")),
                "current": row.get("current"),
                "total": row.get("total"),
            },
        )


def run(config, identifier, descriptor):
    center = Center(config)
    lease = int(descriptor)
    os.set_inheritable(lease, False)
    with center.transaction() as site:
        directory = center.state(site) / identifier
        if not os.path.samestat(os.fstat(lease), (directory / "lease").stat()):
            raise ValueError("Job lease changed")
        job = center.jobs(site)[identifier]
    try:
        status, detail, result = perform(site, job, directory)
    except BaseException as error:
        traceback.print_exc()
        status, detail, result = "failed", str(error) or type(error).__name__, {}
        if worker_request_exists(site, job):
            result.update(lock_retained=True, can_reconnect=True)
    with center.transaction() as current:
        if center.state(current) != directory.parent:
            raise ValueError("Workspace changed while running")
        jobs = center.jobs(current)
        finish(jobs[identifier], status, detail, **result)
        center._save(current, jobs)
        center._advance(current, jobs)
