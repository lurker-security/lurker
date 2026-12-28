"""Coordinate native setup operations from the tools checkout."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from lurker_env.common import console
from lurker_env.common.control import Aborted
from lurker_env.common.dependencies import check_release
from lurker_env.common.inventory import add_site_argument, load_site
from lurker_env.common.layout import prepare_layout, setup_base, setup_directory
from lurker_env.common.lock import HostLock, availability
from lurker_env.common.log_collection import HostLogs
from lurker_env.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_env.common.source import (
    bundle_source,
    package_tools,
    private_directory,
    transfer_file,
    worker_tools,
)
from lurker_env.common.transport.jobs import remote_job
from lurker_env.common.transport.ssh import SSH, RemoteCommandError, RemoteError, inspect_hosts, ssh_options
from lurker_env.common.version import tools_identity

from . import ansible, homebrew_bootstrap, xcode_bootstrap
from .bootstrap import external_paths, invalid_paths, resolve
from .doctor import checklist, display
from .inspection import packages as inspect_packages
from .profiles import load_profile


def operation_id():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]


def inspect(site, selected, identities, errors, *, command="inspect", as_json=True):
    version = worker_tools(tools_identity("environment"), "environment")
    scratch = site.roots.get("temp_root")
    if scratch and not scratch.exists():
        scratch = None
    with tempfile.TemporaryDirectory(prefix="lurker-lab-inspect-", dir=private_directory(scratch) if scratch else None) as temporary:
        path = Path(temporary) / "tools.zip"
        package_tools(path, version)
        archive = path.read_bytes()

    def diagnose(host):
        console.checkpoint()
        if host.id in errors:
            return {"status": "blocked", "reason": errors[host.id]}
        profile = load_profile(host.profile_id, site.path.parent)
        identity = identities[host.id]
        transport = SSH(host)
        tools = {}
        try:
            if console.active():
                console.active().progress(host.id, "Checking installed tools and host requirements")
            host_lock = availability(transport, identity)
            if host.profile_id == "macos":
                tools["homebrew"] = homebrew_bootstrap.inspect(transport)
                tools["xcode"] = xcode_bootstrap.inspect(transport)
            # Invoking Apple's Python stub can open an installation dialog.
            if "xcode" not in tools or tools["xcode"]["ready"] == "yes":
                tools.update(resolve(transport))
            console.checkpoint()
            brew = tools.get("homebrew", {}).get("state")
            native = None
            if tools.get("python") and brew in (None, "ready"):
                native = inspect_packages(transport, tools["python"], host, identity, profile, archive, bootstrap=tools)
            console.checkpoint()
            checks = checklist(profile, identity.record(), tools, native)
            checks.append({"section": "Host", "name": "Host lock", "required": "available",
                           "found": "available" if host_lock["available"] else host_lock["problem"],
                           "status": "ready" if host_lock["available"] else "blocked", "action": ""})
            invalid = invalid_paths(host, tools, profile) if "python" in tools else []
            proposed = []
            if not invalid and brew != "broken":
                if brew == "absent":
                    proposed.append("homebrew")
                if "python" in tools:
                    proposed.extend(name for name in ("git", "python") if not tools[name])
            for row in checks:
                if row["section"] == "Host" and row["name"] in invalid:
                    row["action"] = "Correct the configured path in the site file."
            pending = any(row["status"] != "ready" for row in checks)
            return {"status": "blocked" if pending else "ready", "identity": identity.record(),
                    "profile_sha256": profile["sha256"], "bootstrap": tools,
                    "proposed_bootstrap": proposed,
                    "dependency_packages": profile["packages"], "native_packages": native, "checks": checks}
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
            return {"status": "blocked", "reason": str(error),
                    "checks": checklist(profile, identity.record(), tools, None)}

    records = {}
    if console.active():
        console.active().stage("Check requirements", 0, len(selected))
    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        futures = {pool.submit(diagnose, host): host.id for host in selected}
        for future in as_completed(futures):
            name = futures[future]
            records[name] = future.result()
            if console.active():
                console.active().record(name, records[name])
                console.active().stage("Check requirements", len(records), len(selected))
    records = {host.id: records[host.id] for host in selected}
    payload = {"schema": 1, "command": command, "tools_commit": version["commit"],
               "tools_sha256": hashlib.sha256(archive).hexdigest(), "hosts": records}
    if console.active():
        atomic_json(console.active().root / "results.json", payload)
    if as_json:
        print(json.dumps(payload, indent=2), flush=True)
    elif not console.active():
        for name, record in records.items():
            display(name, record)
    return 2 if any(record["status"] != "ready" for record in records.values()) else 0


def observe_worker(transport, request, job_root):
    """Retry read-only status checks for up to three minutes after contact fails."""
    deadline = None
    last_error = None
    attempt = 0
    while True:
        remaining = 60 if deadline is None else min(60, deadline - time.monotonic())
        if remaining <= 0:
            raise RemoteError(f"{transport.host.id}: setup observation unavailable for 180 seconds; "
                              f"worker state unknown; last error: {last_error}") from last_error
        try:
            control = console.gate()
            if control and request.get("managed"):
                intent = control.intent()
                state = remote_job(transport, request["python"], request["tools_path"], request["tools_sha256"],
                                   "manage", job_root, hashlib.sha256(json_bytes(request)).hexdigest(),
                                   intent["action"], str(intent["sequence"]), timeout=remaining)
                control.acknowledge(state.get("ack"))
                return state
            return remote_job(transport, request["python"], request["tools_path"], request["tools_sha256"],
                              "observe", job_root, timeout=remaining)
        except RemoteError as error:
            if isinstance(error, RemoteCommandError) and error.returncode != 255:
                raise
            last_error = error
            if deadline is None:
                deadline = time.monotonic() + 180
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                continue
            delay = min(5 * 2 ** min(attempt, 2), remaining)
            attempt += 1
            if console.active():
                console.active().detail(transport.host.id, str(error))
                console.active().progress(transport.host.id,
                    f"SSH reconnect · retry {attempt}, {180 - remaining:.0f}s elapsed", status="RECONNECTING")
            else:
                print(f"{transport.host.id} setup connection lost; worker state unknown; "
                      f"reconnecting in {delay:g}s (retry {attempt}, {180 - remaining:.0f}s elapsed): {error}",
                      file=sys.stderr, flush=True)
            time.sleep(delay)


def run_host(site, host, identity, profile, directory, manifest, *, observe_only=False):
    transport = SSH(host)
    local = private_directory(directory / "hosts" / host.id)
    request_file = local / "request.json"
    roots = host.resolved_roots(identity.home)
    job_root = str(setup_directory(roots, manifest["operation"]))
    acquiring = None
    logs = None
    state = {}
    try:
        if observe_only or request_file.exists():
            request = read_json(request_file)
            if request.get("managed") and not console.gate():
                raise ValueError("Use the command center to reconnect to a managed worker")
            if observe_only and (not request.get("managed") or request["action"] != "apply"
                    or request["operation"] != manifest["operation"] or request["host"]["id"] != host.id
                    or request["token"] != manifest["tokens"][host.id]
                    or request["tools_sha256"] != manifest["tools"]["sha256"]):
                raise ValueError("Original managed setup request does not match this operation")
            if request["identity"] != identity.record():
                raise ValueError("host identity changed since the setup operation started")
        else:
            if manifest["action"] == "apply" and external_paths(host, profile):
                invalid = invalid_paths(host, resolve(transport), profile)
                if invalid:
                    record = {"status": "blocked", "reason": "Correct configured tool paths for " + ", ".join(invalid),
                              "lock_retained": False, "remote_root": job_root}
                    atomic_json(local / "result.json", record)
                    return record
            console.checkpoint()
            token = manifest["tokens"][host.id]
            lock = HostLock(transport, identity, token, manifest["operation"])
            acquiring = lock
            lock.acquire()
            acquiring = None
            changes = []
            try:
                console.checkpoint()
                if manifest["action"] in ("apply", "ansible"):
                    if console.active():
                        console.active().progress(host.id, "Installing dependencies")
                        console.active().watch(host.id, local / "ansible.log")
                    if manifest["action"] == "apply" and host.profile_id == "macos":
                        changes = xcode_bootstrap.prepare(transport, identity, local / "xcode-bootstrap.json")
                    console.checkpoint()
                    ansible.install(site, host, roots, manifest, local)
                    console.checkpoint()
                if manifest["action"] != "ansible":
                    tools = resolve(transport)
                    console.checkpoint()
            except Aborted:
                lock.release()
                raise
            except (OSError, RuntimeError, ValueError) as error:
                lock.release()
                record = {"status": "blocked", "reason": str(error), "lock_retained": False, "remote_root": job_root}
                atomic_json(local / "result.json", record)
                return record
            if manifest["action"] == "ansible":
                lock.release()
                record = {"status": "ready", "lock_retained": False, "log": str(local / "ansible.log")}
                atomic_json(local / "result.json", record)
                return record
            missing = [name for name in ("python", "git") if not tools[name]]
            if missing:
                lock.release()
                record = {"status": "blocked", "reason": "Check the package playbook and configured tool paths.",
                          "missing_bootstrap": missing, "lock_retained": False, "remote_root": job_root}
                atomic_json(local / "result.json", record)
                return record
            tools_path = transfer_file(transport, tools["python"], directory / "tools.zip", roots["work_root"])
            bundle_path = None
            if manifest["action"] == "apply":
                bundle_path = transfer_file(transport, tools["python"], directory / "source.bundle", roots["work_root"])
            request = {
                "schema": 1, "action": manifest["action"], "operation": manifest["operation"], "token": token,
                "host": asdict(host), "identity": identity.record(), "profile": profile,
                "python": tools["python"], "git": tools["git"], "tools_path": tools_path,
                "tools_sha256": manifest["tools"]["sha256"], "tools_commit": manifest["tools_commit"],
                "inventory_sha256": site.sha256, "source": manifest.get("source"), "bundle_path": bundle_path,
                "bootstrap_changes": changes, "reserve_bytes": 2 * 1024**3,
            }
            if console.gate():
                request["managed"] = True
            if host.profile_id == "openbsd":
                request["setup_openbsd_memory_maps"] = site.setup_openbsd_memory_maps
            atomic_json(request_file, request)
        if console.active():
            console.active().progress(host.id, "Preparing host and checking requirements")
            logs = HostLogs(console.active(), host.id, transport, request["python"], job_root)
        state = observe_worker(transport, request, job_root)
        if state["status"] == "absent" and not observe_only:
            # A worker has not taken the lock yet. Stop before handing over ownership.
            if request.get("managed") and console.gate():
                try:
                    console.checkpoint()
                except Aborted:
                    HostLock(transport, identity, request["token"], request["operation"]).release()
                    raise
            remote_request = transfer_file(transport, request["python"], request_file, roots["work_root"])
            state = remote_job(transport, request["python"], request["tools_path"], request["tools_sha256"], "launch", job_root,
                               remote_request, sha256_file(request_file), "lurker_env.environment.worker")
        while state["status"] in ("running", "uncertain", "process-check-pending"):
            if logs:
                logs.sync()
            else:
                print(f"{host.id} setup {state['status']}", flush=True)
            progress = state.get("progress", {})
            if console.gate() and progress.get("detail"):
                console.active().progress(host.id, progress["detail"],
                                          current=progress.get("current"), total=progress.get("total"))
            time.sleep(2 if console.gate() else 10)
            state = observe_worker(transport, request, job_root)
            if state["status"] == "uncertain":
                break
        if state["status"] == "terminal":
            result = state["result"]
            receipt = result.get("receipt")
            if receipt:
                actual = hashlib.sha256(json_bytes(receipt)).hexdigest()
                if actual != result["receipt_sha256"]:
                    raise ValueError("setup receipt digest mismatch")
                atomic_json(local / "receipt.json", receipt)
            record = dict(result, remote_root=job_root)
        else:
            reason = ("No worker claim found. Reconnection cannot start a new worker."
                      if state["status"] == "absent" else "worker has no terminal receipt")
            record = {"status": "blocked", "reason": state.get("reason", reason),
                      "remote_root": job_root, "lock_retained": True}
    except RemoteCommandError as error:
        retained = True
        if acquiring is not None and error.returncode == 73:
            try:
                owner = acquiring.inspect()
            except (OSError, ValueError, RuntimeError):
                pass
            else:
                owner_token = owner.get("token") if isinstance(owner, dict) else None
                if owner is None or (isinstance(owner_token, str) and re.fullmatch(r"[0-9a-f]{32}", owner_token)
                                     and owner_token != token):
                    retained = False
        record = {"status": "blocked" if error.returncode in (69, 73) else "failed", "reason": str(error),
                  "remote_root": job_root, "lock_retained": retained}
    except (OSError, ValueError, RuntimeError) as error:
        record = {"status": "blocked", "reason": str(error), "remote_root": job_root, "lock_retained": True}
    # A failed identity check can precede log collection. Until we can observe
    # the original worker, keep reconnect available and prevent a fresh retry.
    if ((observe_only or (logs and request.get("managed"))) and record.get("lock_retained")
            and state.get("status") not in ("terminal", "stopped")
            and not (observe_only and state.get("status") == "absent")):
        record["can_reconnect"] = True
    if logs:
        logs.sync(final=True)
    atomic_json(local / "result.json", record)
    if not console.active():
        print(f"{host.id} setup {record['status']}", flush=True)
    return record


def run(args, site, selected, identities, errors, *, shared=None):
    private_directory(site.output_root)
    prepare_layout(site.roots)
    profiles = {}
    for host in selected:
        if host.id in errors:
            continue
        profiles[host.id] = load_profile(host.profile_id, site.path.parent)
        try:
            check_release(profiles[host.id], identities[host.id])
        except ValueError as error:
            errors[host.id] = str(error)
    if shared and all(host.id in errors for host in selected):
        # A blocked managed attempt has no remote work to resume. In particular,
        # do not package source or hide an SSH failure behind a bundling error.
        output = console.active()
        results = {host.id: {"status": "blocked", "reason": errors[host.id]} for host in selected}
        for name, result in results.items():
            output.record(name, result)
        atomic_json(output.root / "results.json", {"schema": 1, "operation": args.output_operation, "hosts": results})
        return 2
    if getattr(args, "resume", None):
        if not all(character.isalnum() or character == "-" for character in args.resume):
            raise ValueError("invalid setup operation ID")
        directory = setup_base(site) / args.resume
        manifest = read_json(directory / "manifest.json")
        if manifest.get("managed"):
            raise ValueError("Use the command center to reconnect to a managed worker")
        if args.action == "apply" and args.upgrade and not manifest["upgrade"]:
            raise ValueError("cannot add --upgrade to a resumed installation")
        if manifest["inventory_sha256"] != site.sha256 or manifest["action"] != args.action or manifest["hosts"] != [host.id for host in selected]:
            raise ValueError("resume inputs differ from the original setup operation")
    else:
        version = worker_tools(tools_identity("environment"), "environment")
        identifier = getattr(args, "output_operation", None) or operation_id()
        directory = setup_base(site) / identifier
        private_directory(directory.parent)
        directory.mkdir(mode=0o700, exist_ok=bool(console.active()))
        manifest = {"schema": 1, "operation": identifier, "action": args.action, "inventory_sha256": site.sha256,
                    "hosts": [host.id for host in selected], "tokens": {host.id: uuid.uuid4().hex for host in selected},
                    "tools_commit": version["commit"], "tools_identity": version}
        if shared:
            manifest["managed"] = True
        if args.action != "ansible":
            manifest["tools"] = package_tools(directory / "tools.zip", version)
        if args.action in ("apply", "ansible"):
            manifest["upgrade"] = args.upgrade
        if args.action == "apply":
            console.checkpoint()
            if console.active():
                for host in selected:
                    console.active().progress(host.id, "Bundling product source")
            bundle = shared.bundle if shared else bundle_source
            manifest["source"] = bundle(args.repo, args.commit, directory / "source.bundle")
        atomic_json(directory / "manifest.json", manifest)
    if console.active():
        console.active().stage("Prepare hosts", 0, len(selected))
    else:
        print("setup_operation=" + manifest["operation"], flush=True)
    results = {host.id: {"status": "blocked", "reason": errors[host.id]} for host in selected if host.id in errors}
    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        futures = {pool.submit(run_host, site, host, identities[host.id], profiles[host.id], directory, manifest): host.id
                   for host in selected if host.id not in errors}
        for future in as_completed(futures):
            name = futures[future]
            record = results[name] = future.result()
            receipt = record.get("receipt", {})
            dependency_lock = receipt.get("dependency_lock")
            if args.action == "apply" and dependency_lock:
                native = {"installed": dependency_lock["packages"],
                          "proposed": [{"package": item} for item in receipt["missing_packages"]],
                          "capabilities": receipt["capabilities"]}
                record["checks"] = checklist(profiles[name], receipt["identity"], None, native)
            elif receipt.get("reason"):
                record["reason"] = receipt["reason"]
            if console.active():
                console.active().record(name, record)
                console.active().stage("Prepare hosts", len(results), len(selected))
    if args.action == "apply" and not console.active():
        for host in selected:
            display(host.id, results[host.id])
    if console.active():
        for name in errors:
            if name in results:
                console.active().record(name, results[name])
    atomic_json(directory / "results.json", {"schema": 1, "operation": manifest["operation"], "hosts": results})
    if console.active():
        console.active().note("INFO", "Results " + str(directory / "results.json"))
    else:
        print("setup_results=" + str(directory / "results.json"), flush=True)
    statuses = [record["status"] for record in results.values()]
    if "failed" in statuses:
        return 1
    return 0 if all(status == "ready" for status in statuses) else 2


class UsageParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, self.prog + ": " + message + "\n")


def execute(args, site, selected, *, shared=None):
    ssh_options()
    checking = selected if args.action in ("doctor", "inspect") else site.selected()
    if console.active():
        console.active().stage("Check hosts", 0, len(checking))
    if shared:
        # Each coordinator starts with its own target so identity probes overlap.
        checking = sorted(checking, key=lambda host: host.id != selected[0].id)
        identities, errors = inspect_hosts(checking, probe=shared.probe)
    else:
        identities, errors = inspect_hosts(checking)
    console.checkpoint()
    if args.action == "reboot":
        host = selected[0]
        if host.id in errors:
            print(json.dumps({"status": "blocked", "reason": errors[host.id]}), flush=True)
            return 2
        from .guest_reboot import run as reboot
        record = reboot(site, host, identities[host.id], expected_release=args.expected_release, resume=args.resume)
        print(json.dumps(record, indent=2), flush=True)
        return 0 if record["status"] == "ready" else (1 if record["status"] == "failed" else 2)
    if args.action == "recover":
        if not args.operation or not all(character.isalnum() or character == "-" for character in args.operation):
            raise ValueError("invalid setup operation ID")
        host = selected[0]
        if host.id in errors:
            print(json.dumps({"status": "blocked", "reason": errors[host.id]}), flush=True)
            return 2
        from .recovery import recover
        record = recover(site, host, identities[host.id], args.operation)
        print(json.dumps(record, indent=2), flush=True)
        return 0 if record["status"] == "released" else 2
    if args.action in ("doctor", "inspect"):
        return inspect(site, selected, identities, errors, command=args.action,
                       as_json=args.action == "inspect" or args.json)
    return run(args, site, selected, identities, errors, shared=shared)


def main(argv=None):
    from lurker_center.cli import register

    parser = UsageParser(
        prog=sys.argv[0],
        description="Lurker Env manages development hosts over SSH. Use run, tui or web for persistent jobs.",
    )
    commands = parser.add_subparsers(dest="action", title="commands", metavar="COMMAND", required=True)
    register(commands)
    foreground = {
        "doctor": "check host readiness without installing packages",
        "inspect": "print the full Doctor report as JSON",
        "ansible": "install packages and prepare host directories",
        "apply": "run Ansible and prepare the environment and checkout",
        "verify": "compare the host with an earlier Apply receipt",
        "recover": "release a verified terminal setup lock",
        "reboot": "reboot an authorized disposable guest",
    }
    for name, description in foreground.items():
        command = commands.add_parser(name, help=description + " (foreground)", description=description)
        add_site_argument(command)
        if name in ("recover", "reboot"):
            command.add_argument("--host", required=True)
        else:
            command.add_argument("--host", action="append",
                                 help="repeat for multiple targets (default all configured hosts)")
        if name == "doctor":
            command.add_argument("--json", action="store_true", help="print the full checklist as JSON")
        if name in ("apply", "verify", "reboot"):
            command.add_argument("--resume")
        if name == "reboot":
            command.add_argument("--expected-release")
        if name == "recover":
            command.add_argument("--operation", required=True)
        if name in ("apply", "ansible"):
            command.add_argument("--upgrade", action="store_true",
                                 help="upgrade all native repository packages before normal installation")
        if name == "apply":
            command.add_argument("--repo", type=Path, required=True)
            command.add_argument("--commit", default="HEAD")
    args = parser.parse_args(argv)
    output = None
    try:
        if hasattr(args, "handler"):
            return args.handler(args)
        site = load_site(args.config)
        selected = site.selected(args.host)
        if args.action == "reboot":
            from .guest_reboot import validate_target
            validate_target(selected[0], args.expected_release, args.resume)
        if args.action in ("doctor", "inspect", "ansible", "apply", "verify"):
            identifier = getattr(args, "resume", None) or operation_id()
            if not all(character.isalnum() or character == "-" for character in identifier):
                raise ValueError("invalid setup operation ID")
            args.output_operation = identifier
            root = setup_base(site)
            if args.action in ("doctor", "inspect"):
                root = root / "doctor"
            title = {"doctor": "Doctor", "inspect": "Doctor", "ansible": "Ansible",
                     "apply": "Setup", "verify": "Verify setup"}[args.action]
            json_mode = args.action == "inspect" or (args.action == "doctor" and args.json)
            with console.operation(root / identifier, title, [host.id for host in selected], json_mode=json_mode) as output:
                code = execute(args, site, selected)
                output.finish()
                return code
        return execute(args, site, selected)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.CalledProcessError) as error:
        if output is None:
            print(str(error), file=sys.stderr)
        return 64


if __name__ == "__main__":
    raise SystemExit(main())
