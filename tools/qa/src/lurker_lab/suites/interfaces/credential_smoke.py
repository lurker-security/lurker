"""S08 private keyfile and passphrase checks against the installed CLI."""

import os
from pathlib import Path
import stat

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .credential_recipe import credential_smoke_recipe
from .helper_recipe import helper_system
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .private_cleanup import cleanup_private_trees


def fields(item):
    return (item.st_dev, item.st_ino, item.st_uid, item.st_gid, item.st_mode,
            item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)


def keyfile_snapshot(path):
    """Keep credential bytes in memory. Do not return a public digest."""
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != 32):
            return None
        data = os.read(descriptor, 33)
        after = os.fstat(descriptor)
        current = Path(path).lstat()
        if len(data) != 32 or fields(info) != fields(after) or fields(after) != fields(current):
            return None
        return fields(after), data
    except OSError:
        return None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def credential_smoke(case, inputs, identity, state):
    expected = credential_smoke_recipe(identity.host_id)
    if case.recipe != expected or identity.system != helper_system(identity.host_id):
        raise ValueError("credential generation requires its frozen native recipe")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    keyfile = payload / "generated.key"
    case.cleanup = "unknown"
    ready = False
    try:
        result = case.private_operation("keyfile-create", [binary, "generateKeyFile", str(keyfile)],
                                        case.work, environment, inputs)
        terminal_check(case, "keyfile-create-terminal-protocol", result)
        case.check("keyfile-create-exit", result["exit"])
        original = keyfile_snapshot(keyfile)
        case.check("keyfile-private-32-bytes", original is not None)
        result = case.private_operation("passphrase", [binary, "generatePassphrase"], case.work, environment, inputs,
                                        output_profile="generated-passphrase")
        terminal_check(case, "passphrase-terminal-protocol", result)
        case.check("passphrase-exit", result["exit"])
        case.check("passphrase-format", result["generated_passphrase_valid"])
        # Measure ctime around the refused operation itself, without a test
        # read or descriptor close between those two metadata observations.
        before_repeat = fields(keyfile.lstat())
        result = case.private_operation("keyfile-repeat", [binary, "generateKeyFile", str(keyfile)],
                                        case.work, environment, inputs)
        terminal_check(case, "keyfile-repeat-terminal-protocol", result)
        case.check("keyfile-repeat-exit", result["exit"])
        after_repeat = fields(keyfile.lstat()) if os.path.lexists(keyfile) else None
        repeated = keyfile_snapshot(keyfile)
        # Record only comparisons. Neither bytes nor a key digest belong in receipts.
        case.add_evidence("keyfile-preservation", {
            "private_regular": repeated is not None,
            "same_file": repeated is not None and original[0][:7] == repeated[0][:7],
            "same_mtime": repeated is not None and original[0][7] == repeated[0][7],
            "same_ctime": after_repeat is not None and before_repeat[8] == after_repeat[8],
            "same_bytes": repeated is not None and original[1] == repeated[1],
        })
        case.check("keyfile-original-preserved", repeated is not None and before_repeat == after_repeat
                   and original[0][:-1] == before_repeat[:-1] == repeated[0][:-1] and original[1] == repeated[1])
        observed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", observed)
        case.check("installed-source-unchanged", observed.get("bytes_match") is True and observed.get("admin_owned") is True)
        ready = True
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence("credential-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "retained"
        if ready and case.status == "PASS":
            case.check("cleanup-complete", cleanup["clean"])
