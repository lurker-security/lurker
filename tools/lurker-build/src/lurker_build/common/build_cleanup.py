"""Remove only this closed worker's disposable Cargo target directory."""

import os
import shutil
import stat


def retire_build_target(job, *, eligible):
    if not eligible:
        return {"schema": 1, "clean": False, "status": "retained", "reason": "native-resources-retained"}
    descriptor = None
    try:
        descriptor = os.open(job, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
        owner = os.fstat(descriptor)
        if owner.st_uid != os.getuid() or stat.S_IMODE(owner.st_mode) != 0o700:
            return {"schema": 1, "clean": False, "status": "retained", "reason": "job-ownership"}
        try:
            target = os.stat("cargo-target", dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return {"schema": 1, "clean": True, "status": "absent"}
        if (not stat.S_ISDIR(target.st_mode) or target.st_uid != os.getuid()
                or target.st_mode & 0o022 or not shutil.rmtree.avoids_symlink_attacks):
            return {"schema": 1, "clean": False, "status": "retained", "reason": "target-ownership"}
        shutil.rmtree("cargo-target", dir_fd=descriptor)
        try:
            os.stat("cargo-target", dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return {"schema": 1, "clean": True, "status": "removed"}
        return {"schema": 1, "clean": False, "status": "retained", "reason": "target-reappeared"}
    except OSError:
        return {"schema": 1, "clean": False, "status": "retained", "reason": "cleanup-unavailable"}
    finally:
        if descriptor is not None:
            os.close(descriptor)
