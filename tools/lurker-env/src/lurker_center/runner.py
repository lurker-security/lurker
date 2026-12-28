"""One detached process per active host, with an inherited exclusive lease."""

import os
import traceback
from pathlib import Path
from types import SimpleNamespace

from lurker_env.common import console
from lurker_env.common.control import Aborted, Gate
from lurker_env.common.records import read_json
from lurker_env.environment.cli import execute

from .batch import RunInputs
from .jobs import KINDS, Center, fingerprint, finish, operation_root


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
    with center.transaction() as current:
        if center.state(current) != directory.parent:
            raise ValueError("Workspace changed while running")
        jobs = center.jobs(current)
        finish(jobs[identifier], status, detail, **result)
        center._save(current, jobs)
        center._advance(current, jobs)
