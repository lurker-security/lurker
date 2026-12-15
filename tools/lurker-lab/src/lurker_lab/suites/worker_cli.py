"""Native entry point for a locally stored, frozen qualification plan."""

import hashlib
from pathlib import Path
import subprocess
import sys
import time
import uuid

from lurker_lab.common.layout import prepare_layout, qa_directory
from lurker_lab.common.inventory import Host
from lurker_lab.common.transport.jobs import launch_job, observe_job
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.local import LocalTransport
from lurker_lab.common.checks.physical_mac import hardware_problem
from .bundles import load_json
from .collection import collection_lock
from lurker_lab.common.commands import utc_now
from .coordinator import prepare_transfer
from .frozen import verify_archive
from lurker_lab.suites.packages.package_transfer import stage_local_package
from .schema import timestamp
from .snapshots import exit_code
from .worker import native_identity


MODULE = "lurker_lab.suites.worker"


def validate_request(request, frozen, host, identity):
    expected = {"schema": 1, "round": frozen["plan"]["round"], "host": load_json(frozen["files"]["inventory.json"])["hosts"][host.id],
                "identity": identity.record(), "plan_sha256": frozen["plan_sha256"],
                "tools_sha256": hashlib.sha256(frozen["files"]["tools.zip"]).hexdigest(), "python": host.tools.get("python", sys.executable)}
    if any(request.get(key) != value for key, value in expected.items()):
        raise ValueError("native launch request differs from the frozen plan or host identity")
    if sha256_file(request["tools_path"]) != expected["tools_sha256"]:
        raise ValueError("native launch tools differ from the frozen suite")


def local_job(plan_path, host_id, result_dir, *, allowed_hosts=None):
    plan_path = Path(plan_path).absolute()
    if plan_path.name != "round.json":
        raise ValueError("--plan must name round.json in a complete frozen input archive")
    frozen = verify_archive(plan_path.parent)
    if frozen["plan"]["schema"] != 3:
        raise ValueError("source rounds are historical evidence only. Supply a package QA plan")
    if host_id not in frozen["plan"]["hosts"] or allowed_hosts is not None and host_id not in allowed_hosts:
        raise ValueError("host is outside this frozen plan or native adapter")
    host = Host(**load_json(frozen["files"]["inventory.json"])["hosts"][host_id])
    identity = native_identity(host)
    problem = hardware_problem(LocalTransport(), host, identity)
    if problem:
        raise ValueError(problem)
    roots = host.resolved_roots(identity.home)
    round_id = frozen["plan"]["round"]
    expected_result = Path(roots["result_root"]) / round_id / host_id
    if Path(result_dir).absolute() != expected_result:
        raise ValueError("--result-dir must equal the frozen host result root: " + str(expected_result))
    prepare_layout(roots)
    job = qa_directory(roots, round_id)
    preparation = Path(roots["work_root"]) / "qualification-inputs" / round_id
    with collection_lock(preparation):
        if job.exists() or job.is_symlink():
            private_directory(job)
            claim, request = read_json(job / "claim.json"), read_json(job / "request.json")
            validate_request(request, frozen, host, identity)
            expected = {"module": MODULE, "token": request["token"], "request_sha256": sha256_file(job / "request.json"),
                        "tools_sha256": request["tools_sha256"]}
            if claim != expected:
                raise ValueError("existing native job has a different immutable launch claim")
            return job, frozen["plan"], observe_job(job)
        if utc_now() >= timestamp(frozen["plan"]["deadline"]):
            raise ValueError("frozen round deadline passed; no new native worker can start")
        request_path, owner_path = preparation / "request.json", preparation / "owner.json"
        if request_path.exists():
            request = read_json(request_path)
            validate_request(request, frozen, host, identity)
            owner = read_json(owner_path)
            if owner != {"schema": 1, "round": round_id, "identity": identity.record(), "token": request["token"]}:
                raise ValueError("prepared native request has a different lock owner")
            HostLock(LocalTransport(), identity, request["token"], round_id).acquire()
        else:
            python = host.tools.get("python", sys.executable)
            if not Path(python).is_absolute() or not Path(python).is_file():
                raise ValueError("selected native Python is unavailable")
            if owner_path.exists():
                owner = read_json(owner_path)
                if owner["round"] != round_id or owner["identity"] != identity.record():
                    raise ValueError("prepared native lock owner has a different identity")
            else:
                owner = {"schema": 1, "round": round_id, "identity": identity.record(), "token": uuid.uuid4().hex}
                atomic_json(owner_path, owner)
            HostLock(LocalTransport(), identity, owner["token"], round_id).acquire()
            transfer = prepare_transfer(plan_path.parent)
            request = {"schema": 1, "round": round_id, "host": load_json(frozen["files"]["inventory.json"])["hosts"][host_id],
                       "identity": identity.record(), "token": owner["token"], "plan_sha256": frozen["plan_sha256"],
                       "archive": str(plan_path.parent / "launch/inputs.tar.gz"), "archive_sha256": transfer["sha256"],
                       "tools_path": str(plan_path.parent / "tools.zip"), "tools_sha256": hashlib.sha256(frozen["files"]["tools.zip"]).hexdigest(),
                       "python": python}
            atomic_json(request_path, request)
        record = load_json(frozen["files"]["packages.json"])[host.id]
        stage_local_package(plan_path.parent / "packages", roots["work_root"], record)
        state = launch_job(job, request_path, sha256_file(request_path), request["tools_path"], request["tools_sha256"], MODULE)
        return job, frozen["plan"], state


def main(argv=None, *, allowed_hosts=None):
    from .cli import UsageParser
    parser = UsageParser(prog="lurker-test-worker")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--result-dir", type=Path, required=True)
    parser.add_argument("--no-wait", action="store_true")
    args = parser.parse_args(argv)
    try:
        job, plan, state = local_job(args.plan, args.host, args.result_dir, allowed_hosts=allowed_hosts)
        while not args.no_wait and state["status"] in {"running", "process-check-pending"} and utc_now() < timestamp(plan["deadline"]):
            print(args.host + " qualification running", flush=True)
            time.sleep(10)
            state = observe_job(job)
        # Fixed lifecycle metadata only. Product verdicts come from native reports.
        sys.stdout.write(json_bytes(state).decode())
        return exit_code(state["result"]["status"]) if state["status"] == "terminal" and state["result"].get("status") in {"PASS", "FAIL", "INCOMPLETE"} else 2
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 64


if __name__ == "__main__":
    raise SystemExit(main())
