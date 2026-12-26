"""Dispatch one durable native worker and collect fixed report inputs."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import nullcontext
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import time
from threading import Lock
import uuid

from lurker_lab.common.layout import qa_base, qa_directory
from lurker_lab.common.retention import attempt, discard_scratch, remove_tree
from .retention import after_collection
from lurker_lab.common.transport.contact import contacts
from lurker_lab.common.inventory import Host
from lurker_lab.common.transport.jobs import remote_job
from lurker_lab.common.transport.polling import poll
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory, transfer_file
from lurker_lab.common.transport.ssh import IDENTITY_PROBE, parse_identity
from lurker_lab.common.transport.ssh import Identity, RemoteCommandError, RemoteError, SSH, inspect_hosts, ssh_options
from lurker_lab.common.interpreter import resolve
from lurker_lab.common.transport.guest_reboot import same_machine
from .abort import notify, release_idle, stopping
from .bundles import load_json
from .collection import collection_lock, ingest
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.planning.permissions import required_permissions
from .evidence_transfer import unpack_bundle
from .frozen import verify_archive
from lurker_lab.suites.reports.full_report import publish_full_report
from .inputs_transfer import pack_inputs
from lurker_lab.common.checks.physical_mac import hardware_problem
from .qa_planner import prepare_qa
from lurker_lab.suites.reports.publication import publish_snapshot
from .progress import observed_progress, record_progress
from .round_reboot import continue_reboot_case
from .startup import acquire_for_test
from .schema import digest, integer, timestamp


PACK_REMOTE = r'''
import fcntl,hashlib,json,os,pathlib,sys,uuid
tools,expected,root,destination,round_id,host,plan_sha,manifest_sha=sys.argv[1:]
assert hashlib.sha256(pathlib.Path(tools).read_bytes()).hexdigest()==expected
sys.path.insert(0,tools)
from lurker_lab.common.records import atomic_json,read_json,sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.evidence_transfer import pack_bundle
path=pathlib.Path(destination);private_directory(path.parent)
with (path.parent/'guard').open('a+b') as guard:
 fcntl.flock(guard,fcntl.LOCK_EX)
 record_path=path.with_suffix('.json')
 if path.exists() and record_path.exists():
  record=read_json(record_path)
  assert not path.is_symlink() and path.is_file() and sha256_file(path)==record['sha256'] and path.stat().st_size==record['bytes']
 else:
  assert not path.exists() and not path.is_symlink(),'uncertain transfer cache requires reconciliation'
  temporary=path.with_name('.'+path.name+'-'+uuid.uuid4().hex)
  record=pack_bundle(root,temporary,round_id,host,plan_sha,manifest_sha)
  with temporary.open('rb') as stream:os.fsync(stream.fileno())
  os.rename(temporary,path);atomic_json(record_path,record)
 assert record['manifest_sha256']==manifest_sha
 print(json.dumps(record))
'''


def prepare_call(transport, identity, plan, wait, action, *args, cancelled=None):
    """Retry only idempotent preparation and observation, never a worker launch."""
    if not wait or plan["schema"] != 3:
        return action(*args)
    deadline = time.monotonic() + (timestamp(plan["deadline"]) - utc_now()).total_seconds()
    try:
        return action(*args)
    except RemoteCommandError:
        raise
    except RemoteError as error:
        first = [error]

    def retry():
        if cancelled and cancelled():
            raise RemoteCommandError("The operator stopped the round during preparation.", 1)
        if first:
            raise first.pop()
        if parse_identity(transport.host, transport.shell(IDENTITY_PROBE).stdout) != identity:
            raise ValueError("host identity changed during SSH recovery")
        try:
            return True, action(*args)
        except OSError as error:
            raise RuntimeError("local QA input unavailable during recovery") from error

    return poll(retry, deadline, now=time.monotonic, sleep=time.sleep)


def host_clock_problem(transport, *, retry=False):
    before = utc_now().timestamp()
    try:
        observed = transport.run(["/bin/date", "+%s"], timeout=15).stdout.strip()
    except (OSError, RuntimeError) as error:
        if retry and isinstance(error, RemoteError):
            raise
        return "Cannot read the target clock over SSH. Check the SSH connection and /bin/date."
    after = utc_now().timestamp()
    if re.fullmatch(rb"[0-9]{1,11}", observed) is None or after < before:
        return "Cannot compare the coordinator and target clocks. Check the system time on both hosts."
    target = int(observed)
    if target < before - 60 or target > after + 60:
        return f"Target clock differs by more than 60 seconds. Coordinator epoch {int(after)}, target epoch {target}. Synchronize both clocks."
    return None


def round_host(frozen, name):
    """Read the assignment bound to the verified round, independent of later site edits."""
    record = load_json(frozen["files"]["inventory.json"])["hosts"][name]
    if record["id"] != name or name not in frozen["plan"]["hosts"]:
        raise ValueError("host differs from the frozen round assignment")
    # Historical permissions cannot authorize a new launch.
    record.pop("reboot_guest", None)
    record.pop("allow_disruptive_tests", None)
    return Host(**(record | {"devices": tuple(record["devices"])}))


def prepare_transfer(root):
    root = Path(root)
    launch = root / "launch"
    path, record_path = launch / "inputs.tar.gz", launch / "inputs.json"

    def check_published():
        if path.is_symlink() or record_path.is_symlink():
            raise ValueError("frozen input transfer cannot use a symbolic link")
        record = read_json(record_path)
        if sha256_file(path) != record["sha256"] or path.stat().st_size != record["bytes"]:
            raise ValueError("frozen input transfer changed after preparation")
        return record

    if record_path.exists() or record_path.is_symlink():
        return check_published()
    with collection_lock(launch / ".input-transfer", wait=True):
        if record_path.exists() or record_path.is_symlink():
            return check_published()
        if path.is_symlink() or path.exists() and not path.is_file():
            raise ValueError("frozen input transfer requires a regular archive")
        with TemporaryDirectory(prefix=".inputs-", dir=launch) as staging:
            staged = Path(staging) / path.name
            record = pack_inputs(root, staged)
            for request in launch.glob("*/request.json"):
                if read_json(request)["archive_sha256"] != record["sha256"]:
                    raise ValueError("rebuilt input transfer differs from a frozen host request")
            if path.exists() and sha256_file(path) != record["sha256"]:
                path.rename(launch / ("interrupted-inputs-" + uuid.uuid4().hex + ".tar.gz"))
            if not path.exists():
                with staged.open("rb") as stream:
                    os.fsync(stream.fileno())
                staged.rename(path)
            atomic_json(record_path, record)
            return record


WAITING = {"running": "running", "process-check-pending": "waiting for process observation",
           "ssh-observation-pending": "waiting for SSH observation"}


def observe_original(transport, request, envelope, plan, **options):
    action = ("observe-claim", envelope["job_root"], envelope["request_sha256"], "lurker_lab.suites.worker") \
        if plan.get("schema") == 3 else ("observe", envelope["job_root"])
    return remote_job(transport, envelope["bootstrap"], request["tools_path"], request["tools_sha256"],
                      *action, **options)


def wait_worker(transport, request, envelope, local, plan, initial):
    remaining = (timestamp(plan["deadline"]) - utc_now()).total_seconds()
    if remaining <= 0:
        return initial
    deadline = time.monotonic() + remaining
    progress = {"attempts": 0, "deadline": plan["deadline"], "last_contact": None}
    state = initial

    def attempt():
        nonlocal state
        progress["attempts"] += 1
        try:
            if stopping(local.parent, plan):
                notify(transport, request, envelope, local)
            if progress["attempts"] == 1:
                if state["status"] == "ssh-observation-pending":
                    raise RemoteError(state["reason"])
            else:
                state = observe_original(transport, request, envelope, plan,
                                         timeout=min(30, max(0, deadline - time.monotonic())))
        except RemoteCommandError:
            raise
        except RemoteError as error:
            progress.update(connected=False, reason=str(error))
            if stopping(local.parent, plan):
                state = {"status": "unavailable", "cause": "SSH_UNREACHABLE", "lock_retained": True}
                return True, state
            print(transport.host.id + " qualification waiting for SSH observation", flush=True)
            raise
        else:
            progress.update(connected=True, reason=None, last_contact=utc_text(utc_now()))
            observed = record_progress(state, plan, transport.host.id, local)
            if observed:
                progress["worker"] = observed
            elif state["status"] in WAITING:
                print(transport.host.id + " qualification " + WAITING[state["status"]], flush=True)
            return state["status"] not in WAITING, state
        finally:
            try:
                atomic_json(local / "state.json", state)
                atomic_json(local / "observation.json", progress)
            except OSError as error:
                raise RuntimeError("cannot persist host observation") from error

    return poll(attempt, deadline, now=time.monotonic, sleep=time.sleep)


def observe_host(root, frozen, host, identity, *, wait, observe_only=False, site=None):
    root = Path(root)
    plan = frozen["plan"]
    local = private_directory(root / "launch" / host.id)
    envelope_path, request_path = local / "dispatch.json", local / "request.json"
    transport = SSH(host)
    roots = host.resolved_roots(identity.home)
    transfer_root = Path(roots["work_root"]) / plan["round"]

    def check_launch_permission():
        if len(host.test_devices) != len(host.devices):
            raise ValueError(f"hosts.{host.id}.allow_physical_device_tests does not permit this frozen assignment")
        if plan["schema"] != 3:
            return
        for row in plan["plan"]:
            if row["host"] == host.id:
                recipe = frozen["catalog"]["recipes"][row["recipe_sha256"]]
                for flag in required_permissions(recipe):
                    if getattr(host, flag) is not True:
                        raise ValueError(f"hosts.{host.id}.{flag} does not permit this frozen plan")

    def prepare(action, *args):
        return prepare_call(transport, identity, plan, wait, action, *args, cancelled=lambda: stopping(local.parent, plan))

    try:
        intent = local / "launch-intent.json"
        if stopping(local.parent, plan) and not intent.exists():
            return release_idle(local, transport, identity, plan)
        if observe_only and not envelope_path.exists():
            return {"status": "unavailable", "reason": "observation only, no dispatched worker"}
        if not envelope_path.exists():
            problem = prepare(hardware_problem, transport, host, identity)
            if problem:
                record = {"status": "blocked", "reason": problem, "lock_retained": (local / "owner.json").exists()}
                atomic_json(local / "state.json", record)
                return record
        observation_only = False
        if envelope_path.exists():
            envelope, request = read_json(envelope_path), read_json(request_path)
            if sha256_file(request_path) != envelope["request_sha256"]:
                raise ValueError("qualification dispatch identity or request changed")
            original = Identity(**request["identity"])
            if original != identity:
                if (not same_machine(original, identity) or original.boot == identity.boot
                        or original.release != identity.release):
                    raise ValueError("qualification dispatch identity or request changed")
                observation_only = True
        else:
            check_launch_permission()
            if request_path.exists():
                request = read_json(request_path)
                if request["identity"] != identity.record():
                    raise ValueError("qualification host identity changed during preparation")
            else:
                claim_path = local / "owner.json"
                if claim_path.exists():
                    claim = read_json(claim_path)
                    if claim["identity"] != identity.record() or claim["round"] != plan["round"]:
                        raise ValueError("qualification lock claim has a different identity")
                    token = claim["token"]
                else:
                    problem = ("changed SSH alias has no recorded machine identity"
                               if host.ssh != round_host(frozen, host.id).ssh else prepare(lambda: host_clock_problem(transport, retry=wait and plan["schema"] == 3)))
                    if problem:
                        record = {"status": "blocked", "reason": problem, "lock_retained": False}
                        atomic_json(local / "state.json", record)
                        print(host.id + " qualification blocked. " + problem, flush=True)
                        return record
                    token = uuid.uuid4().hex
                    atomic_json(claim_path, {"schema": 1, "token": token, "round": plan["round"], "identity": identity.record()})
                bootstrap = prepare(resolve, transport)["python"]
                if not bootstrap:
                    problem = "Python 3.11 or later is unavailable on the assigned host"
                    record = {"status": "blocked", "reason": problem, "lock_retained": False}
                    atomic_json(local / "state.json", record)
                    print(host.id + " qualification blocked. " + problem, flush=True)
                    return record
                if stopping(local.parent, plan):
                    return release_idle(local, transport, identity, plan)
                acquire_for_test(HostLock(transport, identity, token, plan["round"]), roots, plan, site=site)
                transferred = prepare_transfer(root)
                request = {"schema": 1, "round": plan["round"], "host": load_json(frozen["files"]["inventory.json"])["hosts"][host.id],
                           "identity": identity.record(), "token": token, "plan_sha256": frozen["plan_sha256"],
                           "archive": str(transfer_root / (transferred["sha256"] + ".gz")),
                           "archive_sha256": transferred["sha256"], "tools_path": str(transfer_root / (hashlib.sha256(frozen["files"]["tools.zip"]).hexdigest() + ".zip")),
                           "tools_sha256": hashlib.sha256(frozen["files"]["tools.zip"]).hexdigest(),
                           "python": bootstrap}
                atomic_json(request_path, request)
            bootstrap = request["python"]
            for path, expected in ((root / "tools.zip", request["tools_path"]), (root / "launch/inputs.tar.gz", request["archive"])):
                if prepare(transfer_file, transport, bootstrap, path, str(transfer_root)) != expected:
                    raise ValueError("native input transfer has an unexpected identity")
            remote_request = prepare(transfer_file, transport, bootstrap, request_path, str(transfer_root))
            envelope = {"schema": 1, "bootstrap": bootstrap, "remote_request": remote_request,
                        "request_sha256": sha256_file(request_path), "job_root": str(qa_directory(roots, plan["round"]))}
            atomic_json(envelope_path, envelope)
        if stopping(local.parent, plan) and not intent.exists():
            return release_idle(local, transport, identity, plan)
        state = prepare(observe_original, transport, request, envelope, plan)
        if observe_only:
            atomic_json(local / "state.json", state)
            return state
        if observation_only and state.get("result", {}).get("status") != "reboot-pending":
            if state["status"] != "terminal":
                state = {"status": "stopped", "reason": "new boot with no original terminal receipt",
                         "lock_retained": True}
            atomic_json(local / "state.json", state)
            return state
        if state["status"] == "absent":
            check_launch_permission()
            if plan["schema"] == 3:
                with collection_lock(local.parent / ".dispatch", wait=True):
                    if intent.exists():
                        raise ValueError("uncertain original launch, refusing a second QA worker")
                    if stopping(local.parent, plan):
                        return release_idle(local, transport, identity, plan)
                    if timestamp(plan["deadline"]) <= utc_now():
                        raise ValueError("round deadline expired before launch")
                    atomic_json(intent, {"request_sha256": envelope["request_sha256"]})
            try:
                state = remote_job(transport, envelope["bootstrap"], request["tools_path"], request["tools_sha256"], "launch", envelope["job_root"],
                                   envelope["remote_request"], envelope["request_sha256"], "lurker_lab.suites.worker")
            except RemoteCommandError:
                raise
            except RemoteError as error:
                state = {"status": "ssh-observation-pending", "reason": str(error), "lock_retained": True}
        if stopping(local.parent, plan) and (state["status"] in WAITING
                                             or state.get("result", {}).get("status") == "reboot-pending"):
            notify(transport, request, envelope, local)
        if not wait:
            record_progress(state, plan, host.id, local)
        if wait and state["status"] in WAITING:
            state = wait_worker(transport, request, envelope, local, plan, state)
        resumed = set()
        while state.get("result", {}).get("status") == "reboot-pending":
            key = state["result"]["case_key"]
            if key in resumed:
                raise ValueError("native reboot continuation returned to a completed phase")
            resumed.add(key)
            check_launch_permission()
            next_phase = continue_reboot_case(root, transport, host, envelope, request, state, plan, wait=wait)
            if next_phase == state:
                break
            state = next_phase
        atomic_json(local / "state.json", state)
        return state
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        state = {"status": "unavailable", "reason": str(error), "lock_retained": True}
        if plan.get("schema") == 3:
            state["cause"] = ("COLLECTION_TIMEOUT" if isinstance(error, TimeoutError) else
                              "SSH_UNREACHABLE" if isinstance(error, RemoteError) else "DISPATCH_ERROR")
        atomic_json(local / "state.json", state)
        return state


def receive_archive(transport, python, arguments, incoming, plan, wait, *, launch):
    """Retry only transport failures against the original sealed bundle."""
    deadline = time.monotonic() + (timestamp(plan["deadline"]) - utc_now()).total_seconds()
    retry = wait and deadline > time.monotonic()
    progress = {"attempts": 0, "deadline": plan["deadline"], "last_contact": None}
    raw = incoming / "transfer.tar.gz"

    def timeout():
        if not retry:
            return 3600
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RemoteError("collection deadline reached")
        return min(3600, remaining)

    def attempt():
        progress["attempts"] += 1
        try:
            metadata = transport.python(python, PACK_REMOTE, arguments, timeout=timeout()).stdout
            progress["last_contact"] = utc_text(utc_now())
            packed = load_json(metadata)
            if packed["manifest_sha256"] != arguments[-1] or integer(packed["bytes"], 1) > 8 * 1024**3:
                raise ValueError("native transfer archive has an invalid identity or length")
            record = incoming / "native-transfer-response.json"
            if record.exists() and read_json(record) != packed:
                raise ValueError("native archive changed after interrupted transfer")
            atomic_bytes(record, metadata)
            with raw.open("xb") as output:
                copied = subprocess.run([*ssh_options(), transport.host.ssh, shlex.join(["/bin/cat", arguments[3]])],
                                        stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.PIPE, timeout=timeout())
            if copied.returncode == 255:
                raise RemoteError("SSH interrupted during evidence transfer")
            if copied.returncode != 0 or raw.stat().st_size != packed["bytes"]:
                raise ValueError("native bundle transfer is incomplete")
            return True, packed
        except (RemoteError, subprocess.TimeoutExpired) as error:
            if raw.exists():
                raw.rename(incoming / f"partial-{progress['attempts']}.tar.gz")
            if stopping(launch, plan):
                raise RemoteCommandError("The interrupted transfer can be collected again.", 1) from error
            if isinstance(error, subprocess.TimeoutExpired):
                raise RemoteError("evidence transfer timed out") from error
            raise
        except OSError as error:
            raise RuntimeError("local evidence storage failed") from error
        finally:
            try:
                atomic_json(incoming / "progress.json", progress)
            except OSError as error:
                raise RuntimeError("cannot persist transfer observation") from error

    if retry:
        return poll(attempt, deadline, now=time.monotonic, sleep=time.sleep)
    return attempt()[1]


def collect_host(root, frozen, host, identity, state, *, publication_lock=None, wait=False):
    root = Path(root)
    plan, plan_sha = frozen["plan"], frozen["plan_sha256"]
    missing = {"host": host.id, "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}
    if state.get("status") != "terminal" or state.get("result", {}).get("status") not in {"PASS", "FAIL", "INCOMPLETE"}:
        previous = root / "collection" / (host.id + ".json")
        if previous.exists():
            return read_json(previous)
        if plan["schema"] == 3:
            status = state.get("status")
            if status == "aborted":
                return dict(missing, transfer="pending", reason="round-aborted")
            if status == "blocked":
                return dict(missing, transfer="blocked", reason=state["reason"])
            if status == "terminal":
                cause = "WORKER_ERROR" if state["result"].get("status") == "failed" else "RESULT_INTEGRITY_ERROR"
            elif status in WAITING:
                if not wait:
                    pending = dict(missing, transfer="pending", reason="AWAITING_RECEIPT")
                    progress = observed_progress(state, plan, host.id)
                    if progress and progress["current_key"]:
                        pending.update(current_key=progress["current_key"], updated=progress["updated"])
                    return pending
                cause = "COLLECTION_TIMEOUT"
            elif status == "kernel-changed":
                from .interrupted import collect_interrupted
                return collect_interrupted(root, frozen, host, Identity(**state["after"]), publication_lock,
                                           reboot=state)
            elif status == "stopped":
                if stopping(root / "launch", plan):
                    from .interrupted import collect_interrupted
                    return collect_interrupted(root, frozen, host, identity, publication_lock)
                cause = "WORKER_STOPPED"
            else:
                cause = state.get("cause", "DISPATCH_ERROR")
            return dict(missing, transfer="error", reason=cause)
        return missing
    result = state["result"]
    if result["round"] != plan["round"] or result["host"] != host.id:
        return {"host": host.id, "manifest_sha256": None, "transfer": "invalid", "reason": "integrity"}
    expected_manifest = digest(result["manifest_sha256"])
    local = root / "launch" / host.id
    envelope, request = read_json(local / "dispatch.json"), read_json(local / "request.json")
    roots = host.resolved_roots(identity.home)
    remote_bundle = str(Path(roots["result_root"]) / plan["round"] / host.id / "bundle")
    if result["bundle"] != remote_bundle:
        return {"host": host.id, "manifest_sha256": expected_manifest, "transfer": "invalid", "reason": "integrity"}
    remote_archive = str(Path(roots["work_root"]) / "qualification-transfers" / plan["round"] / (expected_manifest + ".tar.gz"))
    incoming = private_directory(root / "incoming" / host.id / uuid.uuid4().hex)
    raw = incoming / "transfer.tar.gz"
    transport = SSH(host)
    try:
        arguments = [request["tools_path"], request["tools_sha256"], remote_bundle, remote_archive,
                     plan["round"], host.id, plan_sha, expected_manifest]
        packed = receive_archive(transport, envelope["bootstrap"], arguments, incoming, plan, wait, launch=root / "launch")
        bundle = unpack_bundle(raw, packed["sha256"], incoming / "bundle", plan["round"], host.id, plan_sha, expected_manifest)
        with publication_lock if publication_lock is not None else nullcontext():
            accepted = ingest(root, plan, plan_sha, host.id, bundle.root)
        atomic_json(incoming / "transfer.json", {"schema": 1, "archive": packed, "input": accepted})
        if (plan["schema"] == 3 and accepted["transfer"] == "verified"
                and result.get("lock_retained") is False and bundle.json("host.json")["cleanup"] == "clean"):
            # The verified copy under hosts/ is the source for subsequent report revisions.
            attempt(discard_scratch, transport, envelope["bootstrap"],
                    [Path(roots["work_root"]) / plan["round"], Path(remote_archive).parent])
            attempt(remove_tree, incoming / "bundle")
            for copy in incoming.glob("*.tar.gz"):
                attempt(copy.unlink)
        return accepted
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        atomic_json(incoming / "rejected.json", {"schema": 1, "reason": "integrity", "error": str(error), "manifest_sha256": expected_manifest})
        quarantine = private_directory(root / "quarantine" / host.id) / incoming.name
        incoming.rename(quarantine)
        if plan["schema"] == 3 and isinstance(error, (TimeoutError, RemoteError, subprocess.TimeoutExpired)):
            previous = root / "collection" / (host.id + ".json")
            if previous.exists():
                return read_json(previous)
            cause = "TRANSFER_ERROR" if isinstance(error, RemoteError) else "COLLECTION_TIMEOUT"
            return dict(missing, transfer="error", reason=cause)
        return {"host": host.id, "manifest_sha256": expected_manifest, "transfer": "invalid", "reason": "integrity"}


def _collect_round(root, site, *, wait, resume_only=False):
    frozen = verify_archive(root)
    inputs = {}
    publication_lock = Lock()
    plan = frozen["plan"]
    package_round = plan["schema"] == 3
    saved = load_json(frozen["files"]["inventory.json"])["hosts"]
    launch = Path(root) / "launch"

    def one(host):
        previous = Path(root) / "collection" / (host.id + ".json")
        missing = {"host": host.id, "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}
        if package_round:
            stopped = stopping(launch, plan)
            if previous.exists():
                stored = read_json(previous)
                if stopped and stored["transfer"] == "verified":
                    return stored
                if stored["transfer"] == "verified":
                    stamp = digest(stored["manifest_sha256"])
                    if read_json(Path(root) / "hosts" / host.id / stamp / "host.json")["cleanup"] == "clean":
                        return stored
            if stopped and not any((launch / host.id / f).exists() for f in ("owner.json", "launch-intent.json")):
                return dict(missing, transfer="pending", reason="round-aborted")
            try:
                identity, problem = contact(host.id, wait=wait and not stopped, cancelled=lambda: stopping(launch, plan))
            except (RemoteError, TimeoutError):
                if previous.exists():
                    return read_json(previous)
                return dict(missing, transfer="error", reason="SSH_UNREACHABLE")
            if problem:
                if previous.exists():
                    return read_json(previous)
                detail = " ".join(problem.replace(host.ssh, "[host]").split())
                return dict(missing, transfer="blocked", reason=detail[:512] or "Host identity check failed")
        elif host.id in errors:
            return read_json(previous) if previous.exists() else missing
        else:
            identity = identities[host.id]
        original = round_host(frozen, host.id)
        # Use the current transport, but keep the original paths and worker inputs.
        target = replace(original, ssh=host.ssh, allow_reboot=original.allow_reboot and host.allow_reboot,
                         allow_physical_device_tests=original.allow_physical_device_tests and host.allow_physical_device_tests,
                         allow_hardware_stress_tests=original.allow_hardware_stress_tests and host.allow_hardware_stress_tests)
        legacy = "allow_hardware_stress_tests" not in saved[host.id]
        withdrawn = any(device not in host.devices for device in original.devices)
        mode = {"observe_only": True} if legacy or withdrawn or (resume_only and not package_round) else {}
        state = observe_host(root, frozen, target, identity, wait=wait, site=site, **mode)
        options = {"wait": wait} if package_round else {}
        return collect_host(root, frozen, target, identity, state, publication_lock=publication_lock, **options)

    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        order = plan["hosts"]
        if package_round:
            targets = {name: site.hosts[name] for name in order}
            if stopping(launch, plan):
                targets = {name: host for name, host in targets.items()
                           if (launch / name / "owner.json").exists() or (launch / name / "launch-intent.json").exists()}
            ready, contact = contacts(pool, targets, plan["deadline"], SSH)
            order = [*ready, *(name for name in order if name not in targets)]
        else:
            identities, errors = inspect_hosts(site.selected())
        jobs = {pool.submit(one, site.hosts[name]): name for name in order}
        for job in as_completed(jobs):
            host = jobs[job]
            try:
                inputs[host] = job.result()
            except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError) as error:
                if not package_round:
                    raise
                folder = private_directory(Path(root) / "launch" / host)
                atomic_json(folder / "collection-error.json", {"error": str(error), "type": type(error).__name__})
                previous = Path(root) / "collection" / (host + ".json")
                inputs[host] = read_json(previous) if previous.exists() else {
                    "host": host, "manifest_sha256": None, "transfer": "error", "reason": "RESULT_INTEGRITY_ERROR"}
            print(host + " collection " + inputs[host]["transfer"], flush=True)
    options = {"interrupted": True} if stopping(launch, plan) else {}
    return publish_snapshot(root, [inputs[name] for name in frozen["plan"]["hosts"]], utc_text(utc_now()), **options)


def collect_round(root, site, *, wait, resume_only=False):
    # This launch lock is separate from the short evidence publication lock.
    # A new coordinator can continue after process exit, without resetting a file.
    with collection_lock(Path(root) / "launch"):
        result = _collect_round(root, site, wait=wait, resume_only=resume_only)
        from lurker_lab.suites.packages.candidates import publish_candidates
        candidate = None if (Path(root) / "packages.json").exists() else publish_candidates(root, result["revision"])
        if candidate is not None:
            print("qualification_candidates=" + str(candidate), flush=True)
        attempt(after_collection, root, site, result["revision"])
        if "report" not in result:
            page = publish_full_report([qa_base(site)])
            print("full_report=" + str(page), flush=True)
        return result


def run_pilot(site, build, host, *, suites, cases):
    return start_round(prepare_qa(site, build, pilot=host, suites=suites, cases=cases), site)


def start_round(root, site):
    print("qualification_round=" + root.name, flush=True)
    prepare_transfer(root)
    result = collect_round(root, site, wait=True)
    print("qualification_report=" + str(root / "reports" / str(result["revision"]) / result.get("report", "index.html")), flush=True)
    return result
