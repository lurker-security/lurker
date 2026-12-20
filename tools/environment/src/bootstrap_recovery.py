"""Recover a failed initial installer without requiring remote Python or Git."""

import ast
import base64
import json
from pathlib import Path
import zipfile

from lurker_lab.common.layout import setup_base
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.transport.bootstrap_jobs import observe


READ_WORKERS = r'''
set -eu
for root do
    test -f "$root/worker.pid" && test -s "$root/worker.signature"
    printf '%s\t%s\n' "$(cat "$root/worker.pid")" "$(cat "$root/worker.signature")"
done
'''


def literal(archive, module, name):
    tree = ast.parse(archive.read("lurker_lab/environment/" + module + ".py"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name for target in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError("frozen bootstrap input is unavailable: " + module + "." + name)


def missing_tools(transport, host, archive):
    arguments = [host.tools.get(name, "") for name in ("python", "uv", "git")]
    output = transport.shell(literal(archive, "bootstrap", "RESOLVE"), arguments).stdout.decode()
    paths = {}
    for line in output.splitlines():
        name, separator, path = line.partition("\t")
        if not separator or name not in {"python", "git"} or name in paths or (path and not path.startswith("/")):
            raise ValueError("bootstrap recovery has malformed tool postconditions")
        paths[name] = path
    if set(paths) != {"python", "git"}:
        raise ValueError("bootstrap recovery has incomplete tool postconditions")
    return sorted(name for name, path in paths.items() if not path)


def observe_failure(transport, host, identity, manifest, directory):
    local = directory / "hosts" / host.id
    result = read_json(local / "result.json")
    if result.get("status") not in ("failed", "blocked") or not result.get("lock_retained"):
        return {"eligible": False, "reason": "the coordinator has no failed retained bootstrap result"}
    tools = directory / "tools.zip"
    if sha256_file(tools) != manifest["tools"]["sha256"]:
        raise ValueError("frozen bootstrap tool archive digest mismatch")
    token, operation = manifest["tokens"][host.id], manifest["operation"]
    roots = host.resolved_roots(identity.home)
    prefix = Path(roots["work_root"]) / "bootstrap" / operation
    xcode = local / "xcode-bootstrap.json"
    if xcode.exists() and read_json(xcode)["status"] != "ready":
        return {"eligible": False, "reason": "resume the original setup after the required Xcode console action"}
    states, missing = [], []
    with zipfile.ZipFile(tools) as archive:
        profile = json.loads(archive.read("lurker_lab/environment/profiles/" + host.id + ".json"))
        homebrew = local / "homebrew-bootstrap.json"
        if homebrew.exists():
            saved = read_json(homebrew)
            expected = {"machine": identity.machine, "boot": identity.boot, "uid": identity.uid}
            installer = json.loads(archive.read("lurker_lab/common/dependencies/setup.json"))["homebrew"]
            if saved["owner"] != expected or saved["installer"] != installer:
                raise ValueError("Homebrew bootstrap recovery inputs changed")
            download = local / "bootstrap-downloads" / installer["sha256"]
            if download.is_symlink() or sha256_file(download) != installer["sha256"] or download.stat().st_size != installer["bytes"]:
                raise ValueError("restore the frozen Homebrew installer input before recovery")
            arguments = [base64.b64encode(download.read_bytes()).decode("ascii"), installer["sha256"], str(installer["bytes"])]
            states.append(observe(transport, str(prefix.with_name(prefix.name + "-homebrew")), token,
                                  literal(archive, "homebrew_bootstrap", "INSTALL"), arguments))
        bootstrap = local / "bootstrap.json"
        if bootstrap.exists():
            from .bootstrap import missing_packages
            saved = read_json(bootstrap)
            packages = profile["bootstrap"]
            if "before" in saved and saved["inputs"]["packages"] != packages:
                packages = missing_packages(profile, saved["before"])
            expected = {"owner": identity.uid, "machine": identity.machine, "boot": identity.boot,
                        "root": str(prefix), "manager": profile["manager"], "packages": packages}
            if saved["inputs"] != expected:
                raise ValueError("native bootstrap recovery inputs changed")
            states.append(observe(transport, str(prefix), token, literal(archive, "bootstrap", "INSTALL"),
                                  [identity.sudo, profile["manager"], *packages]))
        if (states and all(state["status"] == "terminal" and state["exit"] == 0 for state in states)
                and bootstrap.exists() and saved.get("status") == "started"
                and result.get("reason") == "bootstrap completed without a supported Python and Git"):
            missing = missing_tools(transport, host, archive)
    if not states or any(state["status"] != "terminal" for state in states):
        return {"eligible": False, "reason": "resume the original operation; bootstrap ownership has no terminal proof", "jobs": states}
    if not any(state["exit"] != 0 for state in states) and not missing:
        return {"eligible": False, "reason": "bootstrap commands succeeded; resume the original setup to verify its postconditions", "jobs": states}
    workers = transport.shell(READ_WORKERS, [state["root"] for state in states]).stdout.decode().splitlines()
    pids = set()
    for line in workers:
        pid, separator, signature = line.partition("\t")
        if not separator or not pid.isdigit() or int(pid) <= 0 or not signature:
            raise ValueError("bootstrap worker identity is incomplete")
        pids.add(int(pid))
    if not pids:
        raise ValueError("bootstrap recovery has no recorded worker identities")
    output = transport.run(["/bin/ps", "-ax", "-o", "pid=", "-o", "pgid=", "-o", "state=", "-o", "comm="]).stdout.decode()
    if not output.strip():
        raise ValueError("bootstrap recovery has an empty native process inventory")
    from .recovery import PACKAGE_PROCESSES
    managers = PACKAGE_PROCESSES | {"git", "curl", "wget", "ftp", "fetch", "tar", "installer", "softwareupdate"}
    active = []
    for line in output.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4 or not fields[0].isdigit() or not fields[1].isdigit():
            raise ValueError("bootstrap recovery has an incomplete native process inventory")
        pid, group, state, command = fields
        if not state.startswith("Z") and (int(pid) in pids or int(group) in pids or Path(command).name in managers):
            active.append({"pid": int(pid), "group": int(group), "command": command})
    return {"eligible": not active, "jobs": states, "active": active, "missing_bootstrap": missing,
            "reason": "native bootstrap processes remain live" if active else "failed bootstrap has terminal receipts and no live installer processes"}


def recover(site, host, identity, operation, manifest, transport):
    directory = setup_base(site) / operation
    lock = HostLock(transport, identity, manifest["tokens"][host.id], operation)
    expected = {"schema": 1, "token": lock.token, "operation": operation, "machine": identity.machine,
                "boot": identity.boot, "uid": identity.uid, "host_id": host.id}
    owner = lock.inspect()
    if owner is None:
        return {"status": "released", "reason": "bootstrap lock is already released"}
    if owner != expected:
        return {"status": "blocked", "reason": "bootstrap lock has a different owner, boot, or machine identity"}
    try:
        proof = observe_failure(transport, host, identity, manifest, directory)
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        proof = {"eligible": False, "reason": str(error)}
    record = {"schema": 1, "operation": operation, "host_id": host.id, "identity": identity.record(),
              "kind": "pre-worker-bootstrap", "proof": proof, "status": "blocked"}
    path = directory / "hosts" / host.id / "recovery.json"
    atomic_json(path, record)
    if proof["eligible"]:
        lock.release()
        record["status"] = "released"
        atomic_json(path, record)
    return record
