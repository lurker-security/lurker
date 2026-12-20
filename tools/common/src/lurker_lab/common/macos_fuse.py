"""FUSE inputs for unprivileged macOS builds. Never use for runtime authorization."""

import os
from pathlib import Path
import re
import stat

from .checks.probes import capability


LIB = Path("/usr/local/lib")
INCLUDE = Path("/usr/local/include")
MACFUSE = LIB / "libfuse.2.dylib"
MACFUSE3 = LIB / "libfuse3.4.dylib"
FUSE_T = LIB / "libfuse-t.dylib"


def _check(path, *, directory=False, alias=False):
    try:
        info = path.lstat()
    except OSError as error:
        raise RuntimeError(f"Cannot inspect FUSE build input {path}: {error.strerror}") from error
    owners = {0}
    if directory and path in (LIB, INCLUDE) and os.getuid() == os.geteuid() and os.getgid() == os.getegid():
        owners.add(os.geteuid())
    link = stat.S_ISLNK(info.st_mode)
    if directory:
        valid = stat.S_ISDIR(info.st_mode)
        kind = "real directory"
    else:
        valid = stat.S_ISREG(info.st_mode) or (alias and link)
        kind = "regular file or local library alias" if alias else "regular file"
    if not valid or info.st_uid not in owners or (not link and info.st_mode & 0o022):
        expected = " or ".join(map(str, sorted(owners)))
        raise RuntimeError(
            f"Unsafe FUSE build input {path} (uid {info.st_uid}, gid {info.st_gid}, "
            f"mode {stat.S_IMODE(info.st_mode):04o}). Expected {kind}, uid {expected}, "
            "no group or other write bits on files and directories.")
    return link


def require_build_library(path):
    """Check the build directories, then the library and any local alias target."""
    path = Path(path)
    if path.parent != LIB:
        raise RuntimeError(f"Unexpected FUSE library path {path}")
    for directory in (*reversed(LIB.parents), LIB, INCLUDE):
        _check(directory, directory=True)
    if _check(path, alias=path == FUSE_T):
        target = LIB / path.readlink()
        if target.parent != LIB or not re.fullmatch(r"libfuse-t-[0-9.]+\.dylib", target.name):
            raise RuntimeError(f"Expected {path} to point directly to a versioned FUSE-T library in {LIB}, got {target}")
        _check(target)


def build_capability():
    libraries = [str(path) for path in (MACFUSE, MACFUSE3, FUSE_T)]
    observed = {"libraries": libraries, "build_uid": os.geteuid()}
    try:
        for library in libraries:
            require_build_library(library)
    except (OSError, RuntimeError) as error:
        observed["error"] = str(error)
    return capability("macos.fuse-build-inputs", {"libraries": libraries}, observed,
                      "error" not in observed, observed.get("error", ""))
