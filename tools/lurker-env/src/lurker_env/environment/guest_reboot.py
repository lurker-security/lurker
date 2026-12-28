"""Continue one assigned guest reboot through a persistent machine lock."""

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from lurker_env.common.dependencies import check_release
from lurker_env.common.layout import prepare_layout
from lurker_env.common.lock import HostLock
from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.transport.guest_reboot import (
    PREFLIGHT,
    REBOOT,
    capture,
    launch_locked_reboot,
    observe_new_boot,
    owner_record,
    same_machine,
    validate_target,
)
from lurker_env.common.transport.ssh import SSH, Identity, RemoteError
from lurker_env.common.version import tools_identity

from .profiles import target_profile


def run(site, host, identity, *, expected_release=None, resume=None, timeout=300):
    validate_target(host, expected_release, resume)
    if identity.system == "Darwin":
        raise ValueError("guest reboot requires an assigned disposable guest; macOS is excluded")
    prepare_layout(site.roots, "setup_root")
    reboot_root = site.roots["setup_root"] / "reboot"
    transport = SSH(host)
    if resume:
        directory = reboot_root / resume
        manifest = read_json(directory / "manifest.json")
        if manifest["inventory_sha256"] != site.sha256 or manifest["host_id"] != host.id:
            raise ValueError("guest reboot resume inventory differs from the original operation")
        if expected_release is not None and expected_release != manifest["expected_release"]:
            raise ValueError("guest reboot resume kernel differs from the original operation")
        before = Identity(**manifest["before"])
    else:
        check_release(target_profile(host.profile_id), identity)
        transport.shell(PREFLIGHT, [identity.system, expected_release, identity.sudo])
        native_probe = capture(transport, host, identity)
        operation = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        directory = reboot_root / operation
        reboot_root.mkdir(mode=0o700, exist_ok=True)
        directory.mkdir(mode=0o700)
        manifest = {"schema": 1, "operation": operation, "host_id": host.id, "inventory_sha256": site.sha256,
                    "before": identity.record(), "expected_release": expected_release, "token": uuid.uuid4().hex,
                    "tools_commit": tools_identity("environment")["commit"], "script_sha256": hashlib.sha256(REBOOT.encode()).hexdigest(),
                    "native_probe": native_probe}
        atomic_json(directory / "manifest.json", manifest)
        before = identity
    operation = manifest["operation"]
    print("reboot_operation=" + operation, flush=True)
    # The root-owned lock binds the expected release as well as the operation.
    lock_operation = operation + ":guest-reboot:" + manifest["expected_release"]
    lock = HostLock(transport, before, manifest["token"], lock_operation)
    expected_owner = owner_record(before, manifest["token"], lock_operation)
    record = {"schema": 1, "operation": operation, "host_id": host.id, "before": before.record(),
              "expected_release": manifest["expected_release"], "status": "blocked", "lock_retained": True}

    def save(reason, **fields):
        record.update(reason=reason, **fields)
        atomic_json(directory / "result.json", record)
        return record

    if not same_machine(before, identity):
        return save("guest identity changed; retain the original reboot lock")
    owner = lock.inspect()
    prior = directory / "result.json"
    if prior.exists():
        previous = read_json(prior)
        if (previous.get("status") in ("verified", "ready") and previous.get("after") == identity.record()
                and owner is None and identity.boot != before.boot and identity.release == manifest["expected_release"]):
            return save("the verified reboot lock is already released", status="ready", lock_retained=False, after=identity.record())
    if owner is not None and owner != expected_owner:
        return save("the persistent reboot lock has a different owner")
    if identity.boot == before.boot:
        lock.acquire()
        owner = lock.inspect()
    if owner != expected_owner:
        return save("the persistent reboot lock has a different owner")
    if identity.boot == before.boot:
        if hashlib.sha256(REBOOT.encode()).hexdigest() != manifest["script_sha256"]:
            return save("restore the original tool version before observing its reboot claim")
        roots = host.resolved_roots(before.home)
        job = str(Path(roots["setup_root"]) / "reboot" / operation)
        try:
            state = launch_locked_reboot(transport, host, before, lock, expected_owner, manifest["native_probe"], job)
            record["job"] = state
            if state["status"] == "terminal" and state["exit"] != 0:
                return save("the native reboot command failed; reconcile the retained operation", status="failed")
        except RemoteError as error:
            record["last_observation_error"] = str(error)
        except ValueError as error:
            return save(str(error))
    observation = observe_new_boot(transport, before, manifest["expected_release"], lock, expected_owner, timeout=timeout)
    reason = observation.pop("reason")
    save(reason, **observation)
    if record["status"] != "verified":
        return record
    try:
        lock.release()
    except RemoteError as error:
        return save("resume to verify release of the completed reboot lock", last_observation_error=str(error))
    return save("the assigned guest reboot completed", status="ready", lock_retained=False)
