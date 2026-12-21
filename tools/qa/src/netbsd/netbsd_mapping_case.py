"""Run NetBSD CryFS N05 against the installed package."""

import os
from pathlib import Path
import platform
import secrets
import shutil

from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.directories.directory_preferences import case_sessions, registered_native_mount_matches
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from .netbsd_cryfs_mapping import cryfs_mount_matches, netbsd_cryfs_mapping
from .netbsd_mapping_recipe import netbsd_mapping_recipe
from lurker_lab.suites.storage.storage_inventory import capture_storage


def cryfs_process_snapshot(operation, case, inputs, environment, label):
    argv = ["/bin/ps", "-ax", "-o", "pid=", "-o", "lstart=", "-o", "comm="]
    result = operation(label, argv, inputs.source, environment, timeout_seconds=30)
    with Path(result["log"]).open("rb") as stream:
        output = stream.read(1024 * 1024 + 1)
    if result["status"] != "completed" or result["exit"] != 0 or len(output) > 1024 * 1024 or case.retained:
        raise ValueError("NetBSD CryFS process inventory is unavailable")
    processes = {}
    for line in output.decode("utf-8", errors="strict").splitlines():
        row = line.split(maxsplit=6)
        if len(row) != 7 or not row[0].isdigit():
            raise ValueError("NetBSD process inventory contains an ambiguous process identity")
        if Path(row[6]).name == "cryfs":
            processes[row[0]] = " ".join(row[1:6])
    return processes


def netbsd_mapping_case(case, inputs, identity, state):
    expected = netbsd_mapping_recipe()
    case.guard()
    if (case.recipe != expected or case.planned["key"] != expected["key"] or case.status != "PASS" or case.retained
            or identity.host_id != "netbsd" or identity.system != "NetBSD" or platform.system() != "NetBSD"
            or identity.uid <= 0 or os.getuid() != identity.uid or os.geteuid() != identity.uid):
        raise ValueError("CryFS mapping requires its original NetBSD login-user case")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    try:
        _, before = capture_storage(case, inputs, identity, environment, "cryfs-before")
        processes_before = cryfs_process_snapshot(case.operation, case, inputs, environment, "cryfs-processes-before")
    except (OSError, ValueError):
        before = {}
    if before.get("valid") is not True or case.retained:
        case.block("setup", {"capability": "native-netbsd-storage-inventory"})

    def compile_query(argv):
        result = case.operation("compile-cryfs-mount-probe", argv, case.work, environment, timeout_seconds=120)
        with Path(result["log"]).open("rb") as stream:
            output = stream.read(65537)
        if len(output) > 65536 or result["status"] != "completed" or case.retained:
            raise ValueError("NetBSD mount probe compilation did not complete")
        return {"exit": result["exit"], "stderr": output}

    # The containing directory is an assigned caller-owned scratch directory.
    probe = NativeMountProbe(compile_mount_probe(case.work / "cryfs-mount-probe", inputs.tools["cc"], compile_query))
    case.check("storage-inventory-readable", True)
    fixture = case.work / "cryfs-mapping"
    fixture.mkdir(mode=0o700)
    base_dir = open_mount_directory(str(fixture))
    vault, target = fixture / "vault", fixture / "mnt"
    target.mkdir(mode=0o700)
    original_target = mount_root_metadata(target.lstat())
    args = [binary, "--color=never"]
    secret = secrets.token_urlsafe(32).encode("ascii")
    admitted = None
    mounted = False
    clean = False

    def owns_mount(mount):
        # The puffs label contains only the first bytes of the vault path.
        if (not cryfs_mount_matches(mount, vault) or mount["root"]["uid"] != identity.uid
                or mount["fsid_authority"] != "descriptor" or mount["mountpoint"] != str(target)
                or mount_root_metadata(vault.lstat()) != original_vault):
            return False
        sessions = case_sessions(vault, target)
        if len(sessions) != 1:
            return False
        session = sessions[0]
        return (session["backend"] == "cryfs" and session["readonly"] is False
                and session["source"] == str(vault) and session["mountpoint"] == str(target)
                and session["source_identity"] == {name: original_vault[name] for name in ("device", "inode")}
                and session["mounted_directory"] == {name: mount["root"][name] for name in ("device", "inode")}
                and registered_native_mount_matches(session["mount_identity"], mount, "netbsd"))

    def terminal(label, argv, prompts):
        result = case.private_terminal_operation(label, args + argv, case.work, environment, inputs,
                                                 prompts, [secret] * len(prompts), timeout_seconds=300)
        good = (result["status"] == "completed" and result["exit"] == 0 and result["protocol_valid"] is True
                and not case.retained)
        return good, result

    def check_command(assertion, good, result):
        case.check(assertion, good, argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"],
                   log=result["published_log"],
                   failure_reason="timeout" if result["status"] in {"timeout", "observer-timeout"} else "assertion")

    case.cleanup = "unknown"
    try:
        created, result = terminal("cryfs-create", ["create", "--method", "cryfs", str(vault)],
                                   ["Passphrase: ", "Confirm passphrase: "])
        try:
            original_vault = mount_root_metadata(vault.lstat())
        except OSError:
            original_vault = {}
        check_command("cryfs-created", created and original_vault.get("uid") == identity.uid
                      and original_vault.get("mode") == 0o40700, result)

        mounted, result = terminal("cryfs-mount", ["mount", "--method", "cryfs", str(vault), str(target)], ["Passphrase: "])
        if mounted:
            descriptor = open_mount_directory(str(target))
            try:
                observed = probe.identity(str(target), descriptor)
                if owns_mount(observed):
                    admitted = observed
            finally:
                os.close(descriptor)
        check_command("cryfs-mounted", admitted is not None, result)
        with MountGuard(str(target), admitted, identity.uid, probe=probe) as mounted_guard:
            observed = netbsd_cryfs_mapping(mounted_guard, vault)
        case.add_evidence("cryfs-mapping", observed)
        case.check("cryfs-ordinary-io", observed["ordinary_io"] is True)
        case.check("shared-writable-mapping-unsupported", observed["shared_writable_mapping_unsupported"] is True)
    finally:
        secret = None
        try:
            if not case.retained:
                close_ok = not mounted
                if admitted is not None:
                    installed = installed_package_unchanged(state)
                    if installed.get("bytes_match") is True and installed.get("admin_owned") is True:
                        with MountGuard(str(target), admitted, identity.uid, probe=probe):
                            if not owns_mount(admitted):
                                raise ValueError("The original CryFS session changed before close")
                        closed = case.cleanup_operation("cryfs-close", args + ["unmount", str(target)],
                                                        case.work, environment, timeout_seconds=300)
                        close_ok = closed["status"] == "completed" and closed["exit"] == 0 and not case.retained
                if close_ok:
                    _, after = capture_storage(case, inputs, identity, environment, "cryfs-after", cleanup=True)
                    processes_after = cryfs_process_snapshot(case.cleanup_operation, case, inputs, environment,
                                                             "cryfs-processes-after")
                    case.add_evidence("cryfs-processes", {"before": processes_before, "after": processes_after})
                    same_fixture = mount_root_metadata(os.fstat(base_dir)) == mount_root_metadata(fixture.lstat())
                    safe_mountpoint = mount_root_metadata(target.lstat()) == original_target
                    if (before == after and processes_before == processes_after and not case.retained
                            and same_fixture and safe_mountpoint and not case_sessions(vault, target)
                            and shutil.rmtree.avoids_symlink_attacks):
                        shutil.rmtree(fixture)
                        clean = True
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            case.add_evidence("cryfs-cleanup-error", {"error_type": type(error).__name__})
        finally:
            os.close(base_dir)
        case.cleanup = "clean" if clean else "retained"
        if not clean:
            case.retained.append({"kind": "netbsd-cryfs-fixture", "operation": str(fixture), "reason": "protocol"})
    case.check("native-inventory-restored", clean)
    case.check("cleanup-complete", clean)
