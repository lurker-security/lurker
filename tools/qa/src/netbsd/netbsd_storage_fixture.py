"""Own the private NetBSD storage fixture and observe its native lifecycle."""

import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import pwd
import re
import tempfile

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.common.netbsd_zfs_shutdown import RECEIPT_NAME, REQUEST_NAME
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.fat32_identity import decode_fat32_boot_sector
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from .netbsd_cgd_chain import (CGD_DISKLABEL_MOUNTS, CGD_EXTENT_CHECK_FILESYSTEMS, CGD_HAMMER2_FILE_MIB,
                               CGD_HAMMER2_MIN_BYTES, CGD_REFUSE_FILESYSTEMS, cgd_backing_unit, cgd_ext4_identity,
                               cgd_hammer2_identity, cgd_mount_names, cgd_partition_identity, cgd_slice_extent,
                               cgd_source_chain, disklabel_mount_record, observe_mounted_cgd, vnode_backing_identity)
from .netbsd_cgd_parameters import CGD_PARAMETERS, cgd_parameters, read_cgd_sidecar
from .netbsd_ffs_identity import ffs_mount_record, ffs_superblock_identity
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from .netbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .netbsd_storage import device_units
from .netbsd_storage_release import netbsd_storage_released
from .netbsd_zfs_backing import (netbsd_cgd_zfs_device, netbsd_zfs_identity, netbsd_zfs_pool_names,
                                 require_netbsd_zfs_export, validate_netbsd_cgd_pool_name)


NETBSD_FIXTURE_BASE = "/srv/build/lurker/protected/lab/netbsd-storage-fixtures"
NETBSD_FIXTURE_SCOPE = "installed-netbsd-storage-fixture"
NETBSD_FIXTURE_PHASES = ("write", "append", "verify")


def netbsd_fixture_mounts(claim, query, *, mounted=False):
    result = query([str(root_path("/sbin/mount"))])
    if result["exit"] != 0 or result["stderr"]:
        raise ValueError("NetBSD fixture mount inventory is unavailable")
    rows = parse_native_mounts(result["stdout"], "NetBSD")
    for name in ("source_parent", "mountpoint"):
        path = claim[name]
        if name == "source_parent" and claim.get("configured_close"):
            root_path(path, True)
        if any(row["target"].startswith(path + "/") for row in rows):
            raise ValueError("NetBSD fixture has an unexpected nested mount")
        if name == "mountpoint" and mounted:
            continue
        if any(row["target"] == path for row in rows):
            raise ValueError("NetBSD fixture leaf still has a native mount")
        descriptor = open_mount_directory(path)
        try:
            info = os.fstat(descriptor)
            if mount_root_metadata(info) != claim[name + "_identity"] or info.st_dev != Path(path).parent.stat().st_dev:
                raise ValueError("NetBSD fixture leaf differs from its original identity")
            if name == "mountpoint" and os.listdir(descriptor):
                raise ValueError("NetBSD fixture mountpoint is not empty after normal close")
        finally:
            os.close(descriptor)
    return rows


def netbsd_fixture_source(claim):
    parent = open_mount_directory(claim["source_parent"])
    try:
        if set(os.listdir(parent)) != {"image", "image.cgdparams"}:
            raise ValueError("NetBSD fixture must contain the original image and CGD sidecar")
        descriptor = os.open("image", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            image = storage_source_record(os.fstat(descriptor))
            uid, gid = claim["lock"]["uid"], claim["gid"]
            size = CGD_HAMMER2_FILE_MIB * 1024**2 if claim.get('filesystem') == 'hammer2' else 512 * 1024**2
            if (image["uid"], image["gid"], image["mode"], image["links"], image["bytes"]) != (uid, gid, 0o100600, 1, size):
                raise ValueError("NetBSD fixture image is not the expected private caller-owned file")
            verifier = 'disklabel' if claim.get('filesystem') in CGD_DISKLABEL_MOUNTS else 'ffs'
            sidecar = read_cgd_sidecar(parent, "image", uid, gid, verification=verifier)
            if image != storage_source_record(os.stat("image", dir_fd=parent, follow_symlinks=False)):
                raise ValueError("NetBSD fixture image pathname changed during observation")
            profile = {"sidecar": sidecar}
            if claim["source"] is not None and (claim["source"] != image or claim["profile"] != profile):
                raise ValueError("NetBSD original CGD image or sidecar changed")
            return image, profile
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def netbsd_fixture_query(journal, label, argv):
    observed = native_query(journal, label, argv, timeout=45, limit=16 * 1024**2)
    return {"exit": observed["exit"], "stdout": Path(observed["stdout"]["path"]).read_text(),
            "stderr": Path(observed["stderr"]["path"]).read_text()}


def detached_cgd_source(claim, chain, query):
    """Verify the original provider after a userspace filesystem has exited."""
    unit = chain["cgd"]["unit"]
    if (claim.get("filesystem") not in CGD_REFUSE_FILESYSTEMS
            or chain["boot"] != claim["lock"]["boot"] or chain["image"] != claim["image"]):
        raise ValueError("Expected an original NetBSD file-backed FUSE volume")
    rows = netbsd_fixture_mounts(claim, query)
    source, kind = cgd_mount_names(unit, claim["filesystem"])
    if any((row["source"], row["type"]) == (source, kind) for row in rows):
        raise ValueError("The CGD filesystem is still mounted")
    image, profile = netbsd_fixture_source(claim)
    result = query([str(root_path("/sbin/cgdconfig")), "-lv", unit])
    if result["exit"] or result["stderr"] or cgd_source_chain(result["stdout"], unit, image) != chain["cgd"]:
        raise ValueError("The original CGD mapping or vnode changed")
    if (image, profile) != (chain["source"], chain["profile"]):
        raise ValueError("The original CGD image or sidecar changed")
    guard_owner(claim["lock"])
    return {"cgd": chain["cgd"], "source": image, "profile": profile, "mount": None}


def observe_netbsd_fixture_payload(journal, claim, state, expected_mount, *, boot=None, detached=False):
    if (state["status"] != "open" or state["pending_action"] is not None
            or state["current_chain"]["mount"] != expected_mount):
        raise ValueError("NetBSD payload observation requires the original open fixture")
    directory = Path(tempfile.mkdtemp(prefix="payload-observe-", dir=journal))
    counter = 0

    def query(argv):
        nonlocal counter
        counter += 1
        return netbsd_fixture_query(directory, "read-" + str(counter), argv)

    if detached:
        return detached_cgd_source(claim, state["current_chain"], query)
    netbsd_fixture_mounts(claim, query, mounted=True)
    netbsd_fixture_source(claim)
    chain = observe_mounted_cgd(claim, expected_mount, query, filesystem=claim.get("filesystem", "ffs"), boot=boot)
    if chain != state["current_chain"] or any(kind in chain and chain[kind]['within_slice'] is not True
                                               for kind in CGD_EXTENT_CHECK_FILESYSTEMS):
        raise ValueError("NetBSD reopened a different source during the mounted payload")
    guard_owner(claim["lock"], allow_confirmed_reboot=boot is not None)
    return chain


def shutdown_export_record(owner, boot, chain, *, observe=False):
    active = root_path('/srv/build/lurker/protected/lab/active', True)
    handoff, receipt = active / REQUEST_NAME, active / RECEIPT_NAME
    pool = chain['zfs']['pool']
    validate_netbsd_cgd_pool_name(pool)
    guid = chain['zfs']['pool_guid']
    unit = chain['cgd']['unit']
    provider = '/dev/' + unit + 'a'
    if (re.fullmatch(r'cgd(?:0|[1-9][0-9]{0,4})', unit) is None
            or '/dev/r' + unit + 'a' != chain['zfs']['raw_partition']
            or re.fullmatch('[1-9][0-9]{0,19}', guid) is None):
        raise ValueError('NetBSD shutdown export requires the original CGD slice and pool GUID')
    expected = f"{owner['token']} {boot} {pool} {guid} {provider}\n"
    if observe:
        for path in (handoff, receipt):
            record = root_path(path, single=True)
            if record.stat().st_size > 256 or record.read_text() != expected:
                raise ValueError('NetBSD shutdown export receipt differs from the original pool')
        return {'boot': boot, 'pool': pool, 'pool_guid': guid, 'provider': provider}
    if os.path.lexists(receipt):
        raise ValueError('NetBSD shutdown export already has a receipt')
    fd = os.open(handoff, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as file:
        file.write(expected)
        file.flush()
        os.fsync(file.fileno())


def netbsd_fixture_operation(request, *, configured_close=False, ffs1=False, allow_reboot=False, recheck=None):
    actions = {"prepare", "inspect", "bind-source", "verify-closed", "retire", "observe-payload", "observe-detached"}
    actions.update(prefix + phase for prefix in ("observe-open-", "observe-close-") for phase in NETBSD_FIXTURE_PHASES)
    if allow_reboot:
        actions.update({"reboot-ready", "observe-reboot"})
    if (not isinstance(request, dict) or type(request.get("schema")) is not int or request["schema"] != 1
            or not isinstance(request.get("action"), str) or request["action"] not in actions
            or not isinstance(request.get("transaction"), str) or not re.fullmatch("[a-f0-9]{32}", request["transaction"])):
        raise ValueError("Invalid NetBSD fixture request")
    action, transaction = request["action"], request["transaction"]
    expected_fields = {"schema", "action", "transaction", "lock"}
    filesystem = request.get("filesystem", "ffs")
    if allow_reboot and (filesystem not in {'ffs', 'zfs'} or configured_close):
        raise ValueError('NetBSD reboot requires its assigned CGD file fixture')
    export_at_shutdown = allow_reboot and filesystem == 'zfs'
    if ffs1 != (filesystem == "ufs1") or ffs1 and configured_close:
        raise ValueError("NetBSD fixture requires its planned filesystem")
    if "filesystem" in request:
        if filesystem not in {'ufs1', *CGD_DISKLABEL_MOUNTS} or configured_close:
            raise ValueError("NetBSD fixture requires its planned filesystem")
        expected_fields.add("filesystem")
    if action.startswith("observe-open-") or action in {"observe-payload", "observe-detached"}:
        expected_fields.add("expected_mount")
    if set(request) != expected_fields:
        raise ValueError("NetBSD fixture request has unexpected fields")
    owner = guard_owner(request["lock"], allow_confirmed_reboot=allow_reboot)
    boot = boot_identity() if allow_reboot else None
    prefix = Path(NETBSD_FIXTURE_BASE) / transaction
    if action == "prepare":
        root_directory(prefix.parent, 0o755)
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
        journal = root_directory(prefix / "journal")
        group = pwd.getpwuid(owner["uid"]).pw_gid
        source, mountpoint = prefix / "source", prefix / "mnt"
        for leaf in (source, mountpoint):
            if leaf == source and configured_close:
                root_directory(leaf, 0o755)
                continue
            leaf.mkdir(mode=0o700)
            os.chown(leaf, owner["uid"], group)
            leaf.chmod(0o700)
        claim = {"schema": 1, "scope": NETBSD_FIXTURE_SCOPE, "lock": owner, "transaction": transaction, "gid": group,
                 "source_parent": str(source), "image": str(source / "image"), "mountpoint": str(mountpoint),
                 "source_parent_identity": mount_root_metadata(source.lstat()), "mountpoint_identity": mount_root_metadata(mountpoint.lstat()),
                 "source": None, "profile": None}
        if filesystem != "ffs":
            claim["filesystem"] = filesystem
        if configured_close:
            claim["configured_close"] = True
        state = {"schema": 1, "status": "prepared", "next_phase": 0, "sequence": 0, "pending_action": None,
                 "ffs_id": None, "current_chain": None}
        if allow_reboot:
            claim["reboot"] = True
            state["boot"] = boot
        save_record(journal / "claim.json", claim)
        save_record(journal / "state.json", state)
    else:
        journal = root_path(prefix / "journal", True)
    descriptor = os.open(journal / "guard", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / "guard", single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(journal / "claim.json", single=True).read_bytes())
        state = load_json(root_path(journal / "state.json", single=True).read_bytes())
        if (claim["lock"] != owner or claim["transaction"] != transaction or claim["scope"] != NETBSD_FIXTURE_SCOPE
                or claim.get("filesystem", "ffs") != filesystem
                or claim.get("configured_close", False) is not configured_close
                or claim.get("reboot", False) is not allow_reboot
                or claim["image"] != str(prefix / "source/image") or claim["source_parent"] != str(prefix / "source")
                or claim["mountpoint"] != str(prefix / "mnt") or state["status"] not in {"prepared", "closed", "open", "retired"}
                or type(state["next_phase"]) is not int or not 0 <= state["next_phase"] <= 3
                or type(state["sequence"]) is not int or not 0 <= state["sequence"] < 1000000):
            raise ValueError("NetBSD fixture has an unexpected owner, path, or state")
        if action == "inspect":
            return {"schema": 1, "claim": claim, "state": state}
        if allow_reboot and action != "observe-reboot":
            if state["boot"] != boot or ("reboot_from" in state and "reboot_after" not in state):
                raise ValueError("NetBSD fixture is waiting for its original reboot")
        if action in {"observe-payload", "observe-detached"}:
            return observe_netbsd_fixture_payload(journal, claim, state, request["expected_mount"], boot=boot,
                                                  detached=action == "observe-detached")
        index = state["next_phase"]
        phase = NETBSD_FIXTURE_PHASES[index] if index < len(NETBSD_FIXTURE_PHASES) else None
        if state["status"] == "prepared":
            allowed = {"prepare", "bind-source", "retire"}
        elif state["status"] == "closed":
            allowed = {"verify-closed", "retire"} | ({"observe-open-" + phase} if phase else set())
        elif state["status"] == "open" and phase:
            allowed = {"observe-close-" + phase}
            if allow_reboot and phase == "append":
                allowed.update({"reboot-ready", "observe-reboot"})
        else:
            allowed = set()
        if recheck is not None:
            # Only recovery can repeat the read-only observation of a completed CLI close.
            current = json.dumps(dict(schema=1, claim=claim, state=state), sort_keys=True).encode()
            if (action != "observe-close-verify" or action != state["pending_action"]
                    or hashlib.sha256(current).hexdigest() != recheck):
                raise ValueError("The recovery check differs from the pending NetBSD close.")
        if action not in allowed or (state["pending_action"] is not None and recheck is None):
            raise ValueError("NetBSD fixture action changed order or has an uncertain earlier observation")
        state.update(sequence=state["sequence"] + 1, pending_action=action)
        save_record(journal / "state.json", state)
        counter = 0

        def query(argv):
            nonlocal counter
            counter += 1
            label = "action-" + str(state["sequence"]) + "-read-" + str(counter)
            return netbsd_fixture_query(journal, label, argv)

        opening = action.startswith("observe-open-")
        netbsd_fixture_mounts(claim, query, mounted=opening or action == "reboot-ready")
        if action == "prepare":
            if os.listdir(claim["source_parent"]):
                raise ValueError("NetBSD fixture source directory is not empty")
        elif action == "bind-source":
            claim["source"], claim["profile"] = netbsd_fixture_source(claim)
            state.update(status="closed", release=netbsd_storage_released(claim, None, query))
            save_record(journal / "claim.json", claim)
        elif opening:
            netbsd_fixture_source(claim)
            chain = observe_mounted_cgd(claim, request["expected_mount"], query, filesystem=filesystem, boot=boot)
            if filesystem not in CGD_DISKLABEL_MOUNTS:
                fs_id = chain["ffs"]["filesystem_id"]
                if state["ffs_id"] is not None and state["ffs_id"] != fs_id:
                    version = "FFSv1" if filesystem == "ufs1" else "FFSv2"
                    raise ValueError(f"NetBSD reopened a different {version} filesystem")
                state["ffs_id"] = fs_id
            else:
                fs_id = chain[filesystem] if filesystem == 'hammer2' else chain[filesystem]['filesystem_id']
                field = filesystem + '_id'
                if state.get(field, fs_id) != fs_id:
                    raise ValueError(f'NetBSD reopened a different {filesystem.upper()} volume')
                state[field] = fs_id
            state.update(status="open", current_chain=chain)
        elif action == "reboot-ready":
            netbsd_fixture_source(claim)
            if state["current_chain"]["boot"] != boot or "reboot_from" in state:
                raise ValueError("NetBSD reboot requires the original open append fixture")
            if export_at_shutdown:
                shutdown_export_record(owner, boot, state['current_chain'])
            state["reboot_from"] = boot
        elif action == "observe-reboot":
            marker = root_path("/srv/build/lurker/protected/lab/active/reboot-handoff/from", single=True)
            previous = marker.read_text().strip()
            if (state.get("reboot_from") != previous or state["current_chain"]["boot"] != previous
                    or state["boot"] != previous or previous == boot or "reboot_after" in state):
                raise ValueError("NetBSD confirmed reboot does not match the original open fixture")
            netbsd_fixture_source(claim)
            if export_at_shutdown:
                state['shutdown_export'] = shutdown_export_record(owner, previous, state['current_chain'], observe=True)
            release = netbsd_storage_released(claim, state["current_chain"], query)
            state.update(status="closed", current_chain=None, next_phase=index + 1, release=release,
                         boot=boot, reboot_after=boot)
        elif action.startswith("observe-close-"):
            netbsd_fixture_source(claim)
            release = netbsd_storage_released(claim, state["current_chain"], query)
            state.update(status="closed", current_chain=None, next_phase=index + 1, release=release)
        elif action == "verify-closed":
            netbsd_fixture_source(claim)
            state["release"] = netbsd_storage_released(claim, None, query)
        elif action == "retire":
            if claim["source"] is not None:
                netbsd_fixture_source(claim)
            elif os.listdir(claim["source_parent"]):
                raise ValueError("Retain unbound NetBSD product resources")
            state["release"] = netbsd_storage_released(claim, None, query)
            if claim["source"] is not None:
                netbsd_fixture_source(claim)
                os.unlink(claim["image"] + ".cgdparams")
                os.unlink(claim["image"])
            os.rmdir(claim["source_parent"])
            os.rmdir(claim["mountpoint"])
            if export_at_shutdown and 'shutdown_export' in state:
                active = root_path('/srv/build/lurker/protected/lab/active', True)
                for name in (REQUEST_NAME, RECEIPT_NAME):
                    root_path(active / name, single=True).unlink()
            state["status"] = "retired"
        guard_owner(owner, allow_confirmed_reboot=allow_reboot)
        state["pending_action"] = None
        save_record(journal / "state.json", state)
        return {"schema": 1, "claim": claim, "state": state}
    finally:
        os.close(descriptor)


def administrator_netbsd_fixture_source(*, configured_close=False, ffs1=False, allow_reboot=False, recheck=None):
    source = ("import base64,fcntl,hashlib,json,os,platform,pwd,re,stat,struct,sys,tempfile,time\n"
              "from pathlib import Path\n_probe_children = []\n")
    for name, value in (("NETBSD_FIXTURE_BASE", NETBSD_FIXTURE_BASE), ("NETBSD_FIXTURE_SCOPE", NETBSD_FIXTURE_SCOPE),
                        ("NETBSD_FIXTURE_PHASES", NETBSD_FIXTURE_PHASES), ("CONFIGURED_CLOSE", configured_close),
                        ("FFS1", ffs1), ("ALLOW_REBOOT", allow_reboot), ("RECHECK", recheck),
                        ("RECEIPT_NAME", RECEIPT_NAME), ("REQUEST_NAME", REQUEST_NAME)):
        source += name + " = " + repr(value) + "\n"
    source += f'CGD_PARAMETERS = re.compile({CGD_PARAMETERS.pattern!r})\nCGD_DISKLABEL_MOUNTS = {CGD_DISKLABEL_MOUNTS!r}\n'
    source += f'CGD_HAMMER2_FILE_MIB = {CGD_HAMMER2_FILE_MIB}\nHAMMER2_UUID = {HAMMER2_UUID!r}\n'
    source += f'CGD_HAMMER2_MIN_BYTES = {CGD_HAMMER2_MIN_BYTES}\n'
    source += f'CGD_REFUSE_FILESYSTEMS = {CGD_REFUSE_FILESYSTEMS!r}\n'
    source += f'CGD_EXTENT_CHECK_FILESYSTEMS = {CGD_EXTENT_CHECK_FILESYSTEMS!r}\n'
    source += "\n".join(inspect.getsource(function) for function in (
        unique_object, reject_constant, load_json, root_path, root_directory, boot_identity, confirmed_bsd_handoff,
        guard_owner, save_record,
        NativeProbeTimeout, native_query, bsd_active_references,
        parse_native_mounts, storage_source_record, mount_root_metadata, open_mount_directory, cgd_backing_unit,
        vnode_backing_identity, cgd_source_chain, cgd_mount_names, disklabel_mount_record,
        decode_ntfs_boot_sector, decode_fat32_boot_sector, decode_ext4_superblock, decode_exfat_boot_sector,
        decode_zfs_pool, validate_netbsd_cgd_pool_name, netbsd_cgd_zfs_device, netbsd_zfs_identity,
        netbsd_zfs_pool_names, require_netbsd_zfs_export,
        cgd_slice_extent, cgd_hammer2_identity, cgd_ext4_identity, cgd_partition_identity,
        observe_mounted_cgd, cgd_parameters, read_cgd_sidecar,
        ffs_mount_record, ffs_superblock_identity, device_units, netbsd_storage_released, netbsd_fixture_mounts,
        netbsd_fixture_source, netbsd_fixture_query, detached_cgd_source, observe_netbsd_fixture_payload, shutdown_export_record,
        netbsd_fixture_operation))
    source += """
try:
    raw = sys.stdin.buffer.read(32769)
    if len(raw) > 32768:
        raise ValueError("NetBSD fixture request exceeds its bound")
    result = netbsd_fixture_operation(load_json(raw), configured_close=CONFIGURED_CLOSE, ffs1=FFS1, allow_reboot=ALLOW_REBOOT, recheck=RECHECK)
    print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
except Exception as error:
    print(json.dumps({"schema": 1, "state": "refused", "error_type": type(error).__name__}), flush=True)
    raise SystemExit(1)
finally:
    while any(child.poll() is None for child in _probe_children):
        time.sleep(0.05)
"""
    # Keep the isolated program well below the native 256 KiB argument and environment limit.
    if len(source.encode()) >= 80 * 1024:
        raise ValueError("NetBSD fixture authority source exceeds its bound")
    return source
