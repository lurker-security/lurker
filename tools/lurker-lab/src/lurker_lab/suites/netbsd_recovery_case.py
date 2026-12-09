"""Check that an installed NetBSD CLI requires its original CGD sidecar."""

import hashlib
import os

from .installed_helper import installed_package_unchanged
from .linux_loop_identity import storage_source_record
from .mount_paths import mount_root_metadata, open_mount_directory
from .netbsd_cgd_parameters import read_cgd_sidecar
from .netbsd_recovery_recipe import SIDECAR_CHECKS, netbsd_recovery_recipe


SIDECAR = "image.cgdparams"
TEMPORARY_SIDECAR = "image-withheld.cgdparams"


def netbsd_fixture_image_hash(directory, expected):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    descriptor = os.open("image", flags, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as image:
        before = os.fstat(descriptor)
        if storage_source_record(before) != expected:
            raise ValueError("CGD original image identity changed before the refusal check")
        digest = hashlib.file_digest(image, "sha256").hexdigest()
        after = os.fstat(descriptor)
        current = os.stat("image", dir_fd=directory, follow_symlinks=False)
        if any(storage_source_record(info) != expected or
               (info.st_mtime_ns, info.st_ctime_ns) != (before.st_mtime_ns, before.st_ctime_ns)
               for info in (after, current)):
            raise ValueError("CGD original image changed while its bytes were verified")
    return digest


def withhold_netbsd_sidecar(directory, expected, action):
    uid, gid = expected["uid"], expected["gid"]
    if set(os.listdir(directory)) != {"image", SIDECAR} or read_cgd_sidecar(directory, "image", uid, gid) != expected:
        raise ValueError("CGD refusal requires the original sidecar in its private fixture directory")
    os.rename(SIDECAR, TEMPORARY_SIDECAR, src_dir_fd=directory, dst_dir_fd=directory)
    try:
        os.fsync(directory)
        if (set(os.listdir(directory)) != {"image", TEMPORARY_SIDECAR}
                or read_cgd_sidecar(directory, "image-withheld", uid, gid) != expected):
            raise ValueError("CGD refusal changed the original sidecar identity")
        return action()
    finally:
        if set(os.listdir(directory)) == {"image", TEMPORARY_SIDECAR}:
            retained = read_cgd_sidecar(directory, "image-withheld", uid, gid)
            if retained == expected:
                os.rename(TEMPORARY_SIDECAR, SIDECAR, src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)


def netbsd_missing_sidecar(case, frontend, fixture, passphrase):
    case.guard()
    index = len(case.steps)
    if (case.recipe != netbsd_recovery_recipe("netbsd") or case.status != "PASS" or case.retained
            or [step["id"] for step in case.recipe["assertions"][index:index + len(SIDECAR_CHECKS)]] != list(SIDECAR_CHECKS)
            or frontend.last_dispatched != "close-write" or fixture.case is not case or fixture.state is None
            or fixture.state["status"] != "closed" or fixture.state["next_phase"] != 1 or fixture.uncertain):
        raise ValueError("CGD sidecar refusal requires its original NetBSD case after the first ordinary close")
    installed = installed_package_unchanged(frontend.state)
    case.add_evidence("missing-sidecar-installed-package", installed)
    case.check(SIDECAR_CHECKS[0], installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    claim = fixture.claim
    original = claim["profile"]["sidecar"]
    result, before, after, restored, clean = None, None, None, None, False
    try:
        directory = open_mount_directory(claim["source_parent"])
        try:
            if mount_root_metadata(os.fstat(directory)) != claim["source_parent_identity"]:
                raise ValueError("CGD image directory differs from the original private identity")
            before = netbsd_fixture_image_hash(directory, claim["source"])
            argv = frontend.command_argv("open-write", claim["image"], claim["mountpoint"])

            def refuse():
                return case.private_terminal_operation("missing-sidecar", argv, case.work, fixture.environment, fixture.inputs,
                                                       ["Passphrase: "], [passphrase], timeout_seconds=600)

            result = withhold_netbsd_sidecar(directory, original, refuse)
            if result["status"] == "completed" and not case.retained:
                restored = read_cgd_sidecar(directory, "image", original["uid"], original["gid"])
                after = netbsd_fixture_image_hash(directory, claim["source"])
        finally:
            os.close(directory)
        if result["status"] == "completed" and not case.retained:
            observed = fixture.call("verify-closed")
            clean = observed["state"]["status"] == "closed" and observed["state"]["next_phase"] == 1
    except (OSError, ValueError) as error:
        case.add_evidence("missing-sidecar-observation-error", {"error_type": type(error).__name__})
    finally:
        if not clean or before is None or after != before or restored != original:
            fixture.uncertain = True

    case.add_evidence("missing-sidecar-fixture", {"original_image_sha256": before, "restored_image_sha256": after,
                                                 "original_sidecar": original, "restored_sidecar": restored})
    refused = (result is not None and result["status"] == "completed" and result["protocol_valid"] is True
               and type(result["exit"]) is int and result["exit"] > 0)
    case.check(SIDECAR_CHECKS[1], refused, argv=result.get("argv", []) if result else None,
               exit_value=result.get("exit") if result else None, log=result.get("published_log") if result else None,
               failure_reason="timeout" if result and result["status"] in {"timeout", "observer-timeout"} else "assertion")
    case.check(SIDECAR_CHECKS[2], result["diagnostics"].get("cgd-parameters-missing") is True)
    case.check(SIDECAR_CHECKS[3], clean)
    case.check(SIDECAR_CHECKS[4], before is not None and before == after and restored == original)
