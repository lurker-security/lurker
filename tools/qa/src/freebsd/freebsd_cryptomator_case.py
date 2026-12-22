"""Run the installed FreeBSD managed close case as the assigned login."""

import hashlib
import io
import os
from pathlib import Path
import platform
import re
import stat
import zipfile

from lurker_lab.common.records import atomic_bytes, json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import file_observation
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = "freebsd-cryptomator-busy"
SCRIPT = "freebsd-platform/test-freebsd-cryptomator-busy.py"
ASSETS = (SCRIPT, "bsd-readers/test-filesystem-cli.py", "bsd-readers/native_mount_snapshot.py", "mount-probe.c")
KEY = "freebsd/F05/cryptomator/ufs2/backing/file-backed-dir/login-user/cli/passphrase/none/default"
CHECKS = ("managed-busy-retains-session", "managed-busy-mount-payload", "managed-normal-close")


def freebsd_cryptomator_recipe():
    return {"schema": 1, "key": KEY, "id": "F05", "host": "freebsd", "suite": "platform", "operation": OPERATION,
            "artifact_kind": "installed", "timeout_seconds": 900, "requires": [key_for("freebsd", "B05")],
            "fixture": "private-files", "privilege": "login-user", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"input": dict(BITCOIN)},
            "assertions": [assertion(name) for name in ("installed-artifact-match", "pinned-input-match",
                           "storage-inventory-readable", *CHECKS, "installed-source-unchanged",
                           "native-inventory-restored", "cleanup-complete")]}


def stage_inputs(payload, inputs, fixture):
    tools = bounded_regular_file(inputs.tools_archive, 16 * 1024**2)
    if hashlib.sha256(tools).hexdigest() != inputs.tools_sha256:
        raise ValueError("FreeBSD Cryptomator tools differ from the frozen suite")
    pdf = bounded_regular_file(fixture, BITCOIN["bytes"])
    if len(pdf) != BITCOIN["bytes"] or hashlib.sha256(pdf).hexdigest() != BITCOIN["sha256"]:
        raise ValueError("FreeBSD Cryptomator PDF differs from the frozen input")
    with zipfile.ZipFile(io.BytesIO(tools)) as archive:
        for name in ASSETS:
            entry = archive.getinfo("lurker_lab/_assets/" + name)
            if not 0 < entry.file_size <= 256 * 1024:
                raise ValueError("FreeBSD Cryptomator asset exceeds its bound")
            atomic_bytes(payload / Path(name).name, archive.read(entry))
    atomic_bytes(payload / "bitcoin.pdf", pdf)


def busy_receipt(scratch, uid):
    [directory] = scratch.iterdir()
    info = directory.lstat()
    if (re.fullmatch(r"cryptomator-busy-[a-z0-9_]{8}", directory.name) is None
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != uid):
        raise ValueError("FreeBSD Cryptomator receipt is outside the original private case")
    record = load_json(bounded_regular_file(directory / "result.json", 65536))
    if not isinstance(record, dict):
        raise ValueError("FreeBSD Cryptomator receipt is not an object")
    return record, directory / "mounted"


def matched_commands(record, commands):
    steps = record.get("steps", {})
    return isinstance(steps, dict) and all(json_bytes(steps.get(name)) == json_bytes(
        {"exit_code": code, "prompts": prompts, "timed_out": False}) for name, code, prompts in commands)


def busy_checks(record, target, commit, exit_code):
    bound = record.get("case") == "F05" and record.get("commit") == commit and record.get("input_sha256") == BITCOIN["sha256"]
    session, mount = record.get("managed_session"), record.get("busy_native_mount")
    identity = session.get("mount_identity", "") if isinstance(session, dict) else ""
    processes = [session.get(name) for name in ("process", "supervisor")] if isinstance(session, dict) else []
    try:
        native = load_json(identity.removeprefix("freebsd-fsid:").encode())
        raw = native["fsid"]
        fsid = bytes(raw).hex() if (isinstance(raw, list) and len(raw) == 8
                                    and all(type(byte) is int and 0 <= byte <= 255 for byte in raw)) else ""
        same_mount = (identity.startswith("freebsd-fsid:") and native["target"] == str(target)
                      and native["filesystem"] == "fusefs" and native["source"].startswith("lurker-cryptomator-")
                      and len(fsid) == 16 and int(fsid, 16) != 0 and isinstance(mount, dict)
                      and mount == {"held_fsid": fsid, "table_fsid": fsid, "source": native["source"],
                                    "mountpoint": str(target), "filesystem": "fusefs", "readonly": False}
                      and mount["readonly"] is False)
    except (AttributeError, KeyError, TypeError, ValueError):
        same_mount = False
    retained = (len(processes) == 2 and all(isinstance(item, dict) and type(item.get("pid")) is int and item["pid"] > 1
                                         and isinstance(item.get("birth"), str) and item["birth"] for item in processes)
                and processes[0]["pid"] != processes[1]["pid"] and record.get("busy_jvm_retained") is True
                and record.get("busy_supervisor_retained") is True)
    released = bound and record.get("resources_released") is True and record.get("mount_remaining") is False
    busy = matched_commands(record, (("create", 0, 2), ("mount", 0, 1), ("busy-close", 1, 0)))
    normal = (type(exit_code) is int and exit_code == 0 and record.get("status") == "passed"
              and matched_commands(record, (("normal-close", 0, 0),)) and record.get("managed_close_confirmed") is True)
    return (bound and busy and retained, bound and same_mount and record.get("busy_payload_sha256") == BITCOIN["sha256"],
            released and normal), released


def check_backing(case, identity, before, environment):
    """Prove the existing work filesystem is plain UFS2 without writing a device."""
    work = case.work.resolve(strict=True)
    targets = ((Path(mount_unescape(row["target"])), row) for row in before["mounts"])
    _, mount = max(((target, row) for target, row in targets if work.is_relative_to(target)),
                   key=lambda entry: len(entry[0].parts), default=(None, None))
    if (mount is None or mount["type"] != "ufs" or "rw" not in mount["flags"]
            or not re.fullmatch(r"/dev/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", mount["source"])):
        return False
    sudo, _ = administrator_file(identity.sudo)
    dumpfs, _ = administrator_file("/sbin/dumpfs")
    result = case.operation("ufs2-superblock", [sudo, "-n", "--", dumpfs, "-s", mount["source"]],
                            case.work, environment, timeout_seconds=30)
    return (result["exit"] == 0 and not result["retained"] and
            re.match(rb"^magic\s+19540119 \(UFS2\)", bounded_regular_file(result["log"], 1024**2)) is not None)


def freebsd_cryptomator_case(case, inputs, identity, state, fixture):
    case.guard()
    if (identity.host_id != "freebsd" or identity.system != "FreeBSD" or platform.system() != "FreeBSD"
            or os.getuid() <= 0 or os.getuid() != os.geteuid() or os.getuid() != identity.uid
            or case.recipe != freebsd_cryptomator_recipe() or case.planned["key"] != KEY):
        raise ValueError("FreeBSD Cryptomator requires its original installed case and login")
    if installed_candidate(case, state) != "/usr/local/bin/lurker":
        raise ValueError("FreeBSD Cryptomator requires the native installed CLI")
    observed = file_observation(fixture)
    if not observed["exists"]:
        case.block("setup", {"capability": "pinned-bitcoin-pdf", "available": False})
    case.add_evidence("pinned-input", observed)
    case.check("pinned-input-match", observed.get("regular") is True and observed.get("bytes") == BITCOIN["bytes"]
               and observed.get("sha256") == BITCOIN["sha256"])
    try:
        administrator_file("/usr/bin/cc")
    except (OSError, ValueError):
        case.block("setup", {"capability": "freebsd-base-c-compiler"})
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "cryptomator-storage-before")
    if not before.get("valid") and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    backing = False
    if before.get("valid") and not case.retained:
        try:
            backing = check_backing(case, identity, before, environment)
        except (OSError, ValueError):
            pass
        if not backing and not case.retained:
            case.block("setup", {"capability": "freebsd-ufs2-work-root"})
    case.check("storage-inventory-readable", backing and not case.retained)
    [payload] = grant_directories(case, "payload")
    scratch = payload / "scratch"
    scratch.mkdir(mode=0o700)
    stage_inputs(payload, inputs, fixture)
    commit = inputs.product["commit"]
    argv = [inputs.tools["python"], "-B", str(payload / Path(SCRIPT).name), "--root", str(scratch),
            "--commit", commit, "--pdf", str(payload / "bitcoin.pdf")]
    released, stable, cleaned = False, False, False
    case.cleanup = "unknown"
    try:
        result = case.operation("cryptomator-busy-close", argv, payload, environment, timeout_seconds=600)
        try:
            record, target = busy_receipt(scratch, identity.uid) if not case.retained else ({}, None)
        except (OSError, ValueError):
            record, target = {}, None
        observations, released = busy_checks(record, target, commit, result["exit"])
        public = ("case", "commit", "status", "steps", "managed_session", "busy_native_mount", "input_sha256",
                  "busy_payload_sha256", "busy_jvm_retained", "busy_supervisor_retained", "managed_close_confirmed",
                  "mount_remaining", "resources_released")
        case.add_evidence("cryptomator-managed-close", {name: record[name] for name in public if name in record})
        for name, matched in zip(CHECKS, observations):
            case.check(name, matched and not case.retained, exit_value=result["exit"], log=result["published_log"])
        package = installed_package_unchanged(state)
        case.add_evidence("cryptomator-installed-final", package)
        case.check("installed-source-unchanged", package.get("bytes_match") is True and package.get("admin_owned") is True)
    finally:
        if released and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, "cryptomator-storage-after", cleanup=True)
            stable = after == before and not case.retained
            if stable:
                cleanup = cleanup_private_trees(case)
                case.add_evidence("cryptomator-fixture-cleanup", cleanup)
                cleaned = cleanup["clean"]
        case.cleanup = "clean" if cleaned else "retained"
        if not cleaned:
            case.retained.append({"kind": "freebsd-cryptomator-fixture", "path": str(scratch), "reason": "protocol"})
    case.check("native-inventory-restored", stable)
    case.check("cleanup-complete", cleaned)
