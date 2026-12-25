"""Measure additional allocations and reserve space once per filesystem."""

import os
from pathlib import Path
import stat

from lurker_lab.common.capacity import GIB, MIB, RESERVE, allocation_capacity
from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import OPERATION as DRAGONFLY_LUKS1_PROFILE
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_FIXTURE_BASE
from lurker_lab.suites.file_crypto.isolation_devfs import ROOT_BASE as FILE_ROOT_BASE
from lurker_lab.suites.freebsd.freebsd_geli_profile import freebsd_geli_image_bytes
from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import FIXTURE_ROOT as FREEBSD_GUARDIAN_FIXTURE_ROOT
from lurker_lab.suites.freebsd.freebsd_storage_fixture import FREEBSD_STORAGE_FIXTURE_BASE
from lurker_lab.suites.macos.macos_partition_evidence import PARTITION_IMAGE_BYTES
from lurker_lab.suites.netbsd.netbsd_storage_fixture import NETBSD_FIXTURE_BASE
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import OPERATION as OPENBSD_SOFTRAID_METADATA
from lurker_lab.suites.openbsd.openbsd_storage_fixture import OPENBSD_FIXTURE_BASE


def allocated_target(path):
    """Count existing owned target blocks, without following symbolic links."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 0
    try:
        root = os.fstat(descriptor)
        if root.st_uid != os.getuid() or root.st_mode & 0o022:
            raise ValueError("Cargo target ownership is unavailable")
        seen = set()

        def count(directory):
            total = 0
            for name in os.listdir(directory):
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    continue
                if info.st_dev != root.st_dev or info.st_uid != root.st_uid:
                    raise ValueError("Cargo target contains an unverified allocation")
                key = (info.st_dev, info.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                total += info.st_blocks * 512
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        total += count(child)
                    finally:
                        os.close(child)
                elif not stat.S_ISREG(info.st_mode):
                    raise ValueError("Cargo target contains a special file")
            return total

        return count(descriptor)
    finally:
        os.close(descriptor)


def checkout_capacity(roots):
    return allocation_capacity({"source": (roots["source_root"], GIB),
                                "reports": (roots["result_root"], 128 * MIB)})


def case_capacity(roots, job, environment, host_id, recipe):
    """Use stage estimates; existing verified target blocks reduce new demand."""
    operation = recipe["operation"]
    work, reports, temporary = 256 * MIB, 64 * MIB, 64 * MIB
    allocations = {}
    target_bytes = None
    target_budget = None
    cargo_home = environment.get("CARGO_HOME", str(Path(environment["HOME"]) / ".cargo"))
    if operation in {"workspace-check", "workspace-tests", "release-build"}:
        target_budget = (4 if operation == "release-build" else 8) * GIB
        try:
            target_bytes = allocated_target(Path(job) / "cargo-target")
        except (OSError, ValueError):
            return {"schema": 1, "ready": False, "operation": operation,
                    "admission_enforced": True, "budget_kind": "stage-estimate",
                    "error": "target-allocation-unavailable", "paths": {}, "filesystems": {}}
        allocations["cargo-target"] = (str(Path(job) / "cargo-target"), max(0, target_budget - target_bytes))
        allocations["cargo-cache"] = (cargo_home, GIB)
    if operation == "release-build":
        work, reports, temporary = GIB, 512 * MIB, GIB
        allocations["native-cache"] = (roots["cache_root"], 6 * GIB)
    elif operation == "script-tests":
        work, reports, temporary = 512 * MIB, 128 * MIB, 256 * MIB
    elif operation in {"package-install", "admit-product"}:
        work, reports, temporary = 2 * GIB, 256 * MIB, 256 * MIB
        if host_id == "gentoo":
            work = 256 * MIB
            allocations["candidate"] = ("/srv/build/lurker/protected/gentoo-candidates", GIB)
            allocations["portage"] = ("/srv/build/lurker/protected/gentoo-distfiles", 2 * GIB)
    elif operation == "firefox":
        scratch = str(job) if recipe.get("privilege") == "login-user" else "/srv/build/lurker/protected/lab"
        allocations["campaign-fixture"] = (scratch, (512 if operation == "firefox" else 320) * MIB)
    elif operation == "io-error":
        allocations["io-error-fixture"] = ("/srv/build/lurker/protected/lab", 64 * MIB)
    elif operation == "file-dependencies":
        if host_id == "macos":
            work = 2 * GIB
        else:
            allocations["isolated-runtime"] = (FILE_ROOT_BASE, 2 * GIB - work)
    elif operation in {"desktop-smoke", "desktop-mismatch"}:
        allocations["x11-temporary"] = ("/tmp", 64 * MIB)
    elif operation == "openbsd-cryfs-authorization":
        allocations["cryfs-fixture"] = (str(job), 64 * MIB)
    elif operation in {"openbsd-reader-import", "freebsd-reader-import"}:
        allocations["reader-fixture"] = ("/srv/build/lurker/protected/lab", 2 * GIB)
        allocations["reader-auxiliary"] = ("/tmp", GIB)
    elif operation == "freebsd-pefs-ufs2":
        allocations["pefs-backing"] = ("/srv/build/lurker/protected/lab/freebsd-pefs-fixtures", 256 * MIB)
    elif operation in {"freebsd-guardian-file", "freebsd-guardian-device"}:
        image = freebsd_geli_image_bytes(recipe["parameters"]["filesystem"])
        copies = 1 if operation == "freebsd-guardian-device" else 2
        allocations["guardian-fixture"] = (FREEBSD_GUARDIAN_FIXTURE_ROOT, copies * image + 256 * MIB)
    elif operation in {'macos-veracrypt-storage', 'macos-veracrypt-keyfile', 'macos-native-guardian', 'macos-ufs2-rename'}:
        work = 2 * recipe['parameters']['image_mib'] * MIB
    elif operation == 'macos-native-reopen' and recipe['parameters']['backend'] == 'veracrypt':
        work = 2 * recipe['parameters']['image_mib'] * MIB
    elif operation in {'macos-partition-storage', 'macos-device-policy'}:
        work = PARTITION_IMAGE_BYTES
    elif operation == 'macos-directory-storage':
        work, temporary = 512 * MIB, 256 * MIB
    elif (operation in {'bsd-veracrypt-keyfile', 'bsd-veracrypt-refusal'}
          or operation == 'bsd-veracrypt-profile' and not recipe.get('parameters', {}).get('assigned_partition')
          or host_id == 'macos' and operation in {'cli-storage', 'helper-storage', 'desktop-storage', 'storage-option-refusal'}):
        work = GIB
    elif operation == "desktop-storage":
        allocations["x11-temporary"] = ("/tmp", 64 * MIB)
        fixture = {"freebsd": FREEBSD_STORAGE_FIXTURE_BASE, "netbsd": NETBSD_FIXTURE_BASE,
                   "openbsd": OPENBSD_FIXTURE_BASE, "dragonflybsd": DRAGONFLY_FIXTURE_BASE}
        allocations["encrypted-fixture"] = (fixture.get(host_id, "/srv/build/lurker/protected/lab/storage-fixtures"), GIB)
    elif operation == DRAGONFLY_LUKS1_PROFILE:
        allocations["encrypted-fixture"] = (DRAGONFLY_FIXTURE_BASE, GIB)
    elif operation == OPENBSD_SOFTRAID_METADATA:
        allocations["encrypted-fixture"] = (OPENBSD_FIXTURE_BASE, GIB)
    elif operation == "openbsd-storage-reboot":
        allocations["encrypted-fixture"] = (OPENBSD_FIXTURE_BASE, GIB)
    elif operation == "dragonfly-storage-reboot":
        allocations["encrypted-fixture"] = (DRAGONFLY_FIXTURE_BASE, GIB)
    elif operation == "linux-directory-reboot":
        allocations["directory-backing"] = ("/srv/build/lurker/protected/lab/plain-btrfs", 512 * MIB)
    elif operation == "netbsd-directory-reboot":
        allocations["directory-backing"] = ("/srv/build/lurker/protected/lab/netbsd-plain-ffs", 512 * MIB)
    elif operation == "freebsd-directory-reboot":
        allocations["directory-backing"] = ("/srv/build/lurker/protected/lab/plain-ufs2", 512 * MIB)
    elif operation in {"cli-storage", "helper-storage", "sqlite-profile", "freebsd-geli-profile", "netbsd-cgd-metadata",
                      "linux-ufs1-file", "fedora-ufs2-namespace", "debian-ufs2-helper", "linux-ufs2-namespace",
                      "linux-luks-metadata", "linux-veracrypt-metadata", "linux-storage-reboot",
                      "netbsd-storage-reboot"} or (operation == 'storage-option-refusal' and host_id != 'macos'):
        fixture = {"freebsd": "freebsd-storage-fixtures", "netbsd": "netbsd-storage-fixtures"}.get(host_id, "storage-fixtures")
        profile_bytes = recipe.get('parameters', {}).get('profile', {}).get('source_bytes') or GIB
        needed = freebsd_geli_image_bytes(recipe['parameters']['filesystem']) if operation == 'freebsd-geli-profile' else profile_bytes
        allocations["encrypted-fixture"] = ("/srv/build/lurker/protected/lab/" + fixture, max(GIB, needed))
    elif operation in {"linux-create-policy", "linux-cross-mode", "linux-keyslot-payload"}:
        work = GIB
    elif operation == "linux-tagged-mount":
        work = 2 * GIB
    elif operation == 'linux-device-policy':
        allocations['policy-device'] = ('/srv/build/lurker/protected/lab/policy-devices', GIB)
    finalization = recipe["phase"] == "finalize"
    if finalization:
        work = reports = temporary = 0
    allocations.update(work=(str(job), work), reports=(roots["result_root"], reports),
                       temporary=(environment["TMPDIR"], temporary))
    if operation in {"package-install", "package-cycle", "admit-product", "restore-product"}:
        prefix = "/usr/pkg" if host_id == "netbsd" else "/usr/local"
        records = "/var/db"
        if host_id not in {"macos", "netbsd", "openbsd", "freebsd", "dragonflybsd"}:
            prefix = "/usr/lib"
            records = "/var/db/pkg" if host_id == "gentoo" else "/var/lib"
            allocations["integration"] = ("/usr/share", 64 * MIB if not finalization else 0)
            allocations["launchers"] = ("/usr/bin", 16 * MIB if not finalization else 0)
        if host_id == "macos":
            prefix = "/opt/srv/build/lurker/protected/macos-apps"
            records = "/opt/srv/build/lurker/protected/lab"
        allocations["installation"] = (prefix, GIB if not finalization else 0)
        allocations["package-records"] = (records, 64 * MIB if not finalization else 0)
    result = allocation_capacity(allocations)
    result.update(operation=operation, admission_enforced=not finalization,
                  target_allocated_bytes=target_bytes, target_budget_bytes=target_budget,
                  budget_kind="stage-estimate")
    return result
