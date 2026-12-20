"""Reconcile a terminal setup failure before releasing its retained lock."""

import json
from pathlib import Path
import subprocess

from lurker_lab.common.layout import setup_base, setup_directory
from lurker_lab.common.transport.jobs import live_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import package_tools, private_directory, transfer_file, worker_tools
from lurker_lab.common.transport.ssh import SSH
from lurker_lab.common.version import tools_identity


PACKAGE_PROCESSES = {
    "apt", "apt-get", "dpkg", "dnf", "dnf5", "rpm", "zypper", "pacman", "emerge",
    "pkg", "pkg_add", "pkgin", "brew", "sudo", "make", "gmake", "cc", "c++", "cc1",
    "cc1plus", "clang", "clang++", "gcc", "g++", "ld", "lld",
}


def observe_recovery(root, request_sha256, token, *, reconcile_resources=False, temp_root="/tmp"):
    root = private_directory(root)
    claim = read_json(root / "claim.json")
    if claim["module"] != "lurker_lab.environment.worker" or claim["request_sha256"] != request_sha256 or claim["token"] != token:
        return {"eligible": False, "reason": "setup launch claim differs from the original request"}
    terminal_path = root / "terminal.json"
    if not terminal_path.exists():
        return {"eligible": False, "reason": "setup has no terminal result"}
    result = read_json(terminal_path)
    if result["status"] != "failed" or not result.get("lock_retained"):
        return {"eligible": False, "reason": "setup result does not declare a failed retained lock"}
    workers = []
    for name in ("launcher.json", "worker.json"):
        path = root / name
        if path.exists():
            identity = read_json(path)
            if live_identity(identity):
                return {"eligible": False, "reason": "setup worker is still live"}
            workers.append(identity["pid"])
    if not workers:
        return {"eligible": False, "reason": "setup has no recorded worker identity"}
    gnupg_proof = None
    crypto_path = root / "gnupg-probe.json"
    if crypto_path.exists():
        crypto = read_json(crypto_path)
        if crypto.get("observed", {}).get("retained_keyring") and not crypto["observed"].get("cleanup"):
            if reconcile_resources:
                from .gnupg_recovery import reconcile
                gnupg_proof = reconcile(root, temp_root=temp_root)
            if not gnupg_proof or gnupg_proof["status"] != "ready":
                return {"eligible": False, "reason": "retained GnuPG probe resources require verified reconciliation",
                        "resources": gnupg_proof or crypto.get("agent")}
    observed = subprocess.run(["ps", "-ax", "-o", "pid=", "-o", "pgid=", "-o", "state=", "-o", "comm="],
                              capture_output=True, text=True, timeout=30, check=True)
    if not observed.stdout.strip():
        return {"eligible": False, "reason": "native process inventory is empty"}
    active = []
    for line in observed.stdout.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4:
            return {"eligible": False, "reason": "native process inventory is incomplete"}
        pid, group, state, command = fields
        name = Path(command).name
        if not state.startswith("Z") and (int(group) in workers or name in PACKAGE_PROCESSES):
            active.append({"pid": int(pid), "group": int(group), "command": name})
    libraries = None
    if not active and (root / "install-netbsd-fuse.json").exists():
        if not reconcile_resources:
            return {"eligible": False, "reason": "native NetBSD library installation requires verified reconciliation"}
        try:
            from .netbsd_library_recovery import reconcile
            libraries = reconcile(root, request_sha256, token)
        except (OSError, ValueError, RuntimeError) as error:
            libraries = {"status": "blocked", "reason": str(error)}
        if libraries.get("status") != "ready":
            return {"eligible": False, "reason": "native NetBSD library recovery is unresolved", "libraries": libraries}
    return {"eligible": not active, "active": active, "gnupg": gnupg_proof, "libraries": libraries,
            "reason": "native setup processes remain live" if active else "terminal setup has no live package or build processes"}


REMOTE_PROBE = r'''
import hashlib,json,pathlib,sys
tools=pathlib.Path(sys.argv[1])
if hashlib.sha256(tools.read_bytes()).hexdigest()!=sys.argv[2]: raise ValueError('tool digest mismatch')
sys.path.insert(0,str(tools))
from lurker_lab.environment.recovery import observe_recovery
print(json.dumps(observe_recovery(sys.argv[3],sys.argv[4],sys.argv[5],reconcile_resources=True,temp_root=sys.argv[6])))
'''


def recover(site, host, identity, operation):
    directory = setup_base(site) / operation
    manifest = read_json(directory / "manifest.json")
    if manifest["inventory_sha256"] != site.sha256 or host.id not in manifest["hosts"]:
        raise ValueError("recovery inventory differs from the setup operation")
    local = directory / "hosts" / host.id
    request_path = local / "request.json"
    if not request_path.exists():
        from .bootstrap_recovery import recover as recover_bootstrap
        return recover_bootstrap(site, host, identity, operation, manifest, SSH(host))
    request = read_json(request_path)
    if request["identity"] != identity.record():
        return {"status": "blocked", "reason": "host identity changed after the setup failure"}
    transport = SSH(host)
    lock = HostLock(transport, identity, request["token"], operation)
    owner = lock.inspect()
    if owner is None:
        return {"status": "released", "reason": "setup lock is already released"}
    if owner["token"] != request["token"] or owner["operation"] != operation:
        return {"status": "blocked", "reason": "machine lock belongs to another operation"}
    version = worker_tools(tools_identity("environment"), "environment")
    tools = local / "recovery-tools.zip"
    artifact = package_tools(tools, version)
    roots = host.resolved_roots(identity.home)
    remote_tools = transfer_file(transport, request["python"], tools, roots["work_root"])
    job_root = str(setup_directory(roots, operation))
    observed = transport.python(request["python"], REMOTE_PROBE,
                                [remote_tools, artifact["sha256"], job_root, sha256_file(request_path),
                                 request["token"], roots.get("temp_root", "/tmp")])
    proof = json.loads(observed.stdout)
    record = {"schema": 1, "operation": operation, "host_id": host.id, "identity": identity.record(),
              "tools_commit": version["commit"], "proof": proof, "status": "blocked"}
    atomic_json(local / "recovery.json", record)
    if proof["eligible"]:
        lock.release()
        record["status"] = "released"
        atomic_json(local / "recovery.json", record)
    return record
