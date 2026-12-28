"""Inspect macOS FUSE prerequisites. The guardian still verifies its own runtime."""

import os
from pathlib import Path
import re
import stat
import subprocess

from .checks.probes import capability
from .dependencies import inputs
from .records import sha256_file


LIB = Path("/usr/local/lib")
INCLUDE = Path("/usr/local/include")
MACFUSE = LIB / "libfuse.2.dylib"
MACFUSE3 = LIB / "libfuse3.4.dylib"
FUSE_T = LIB / "libfuse-t.dylib"
MACFUSE3_RUNTIME = "macos.macfuse3-runtime"
# Match the guardian's requirement. Both providers use the same library identifier.
MACFUSE3_REQUIREMENT = '-R=identifier libfuse3 and anchor apple generic and certificate leaf[subject.OU] = "3T5GSNBU6W"'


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


def _verify_macfuse3():
    return subprocess.run(["/usr/bin/codesign", "--verify", MACFUSE3_REQUIREMENT, MACFUSE3],
                          capture_output=True, timeout=10).returncode


def runtime_capability():
    """Only the installed library can satisfy the native guardian."""
    expected = {"path": str(MACFUSE3), "requirement": MACFUSE3_REQUIREMENT, "codesign_exit": 0}
    observed = {"path": str(MACFUSE3)}
    try:
        observed["codesign_exit"] = _verify_macfuse3()
        action = (f"VeraCrypt Btrfs and XFS require native macFUSE 3 at {MACFUSE3}. "
                  "If FUSE-T replaced it, reinstall and approve macFUSE after FUSE-T.")
    except (OSError, subprocess.TimeoutExpired) as error:
        observed["error"] = str(error)
        action = f"Check /usr/bin/codesign and retry verification of {MACFUSE3}."
    return capability(MACFUSE3_RUNTIME, expected, observed, observed.get("codesign_exit") == 0, action)


def macfuse_sdk_package():
    """FUSE-T can overwrite the native macFUSE 3 library during installation."""
    if _verify_macfuse3() == 0:
        return None
    sdk = inputs("macos-filesystems")["macfuse_sdk"]
    version = sdk["version"]
    package = Path("/opt/homebrew/Caskroom/macfuse") / version / "Extras" / f"macFUSE {version}.pkg"
    if package.is_symlink() or not package.is_file() or sha256_file(package) != sdk["pkg_sha256"]:
        raise RuntimeError(f"Expected native macFUSE 3 at {MACFUSE3} or {package} "
                           f"with SHA256 {sdk['pkg_sha256']}")
    return package


def build_capability():
    libraries = [str(path) for path in (MACFUSE, MACFUSE3, FUSE_T)]
    observed = {"libraries": libraries, "build_uid": os.geteuid()}
    try:
        for library in libraries:
            require_build_library(library)
        package = macfuse_sdk_package()
        if package:
            observed["macfuse_sdk_package"] = str(package)
        required = [INCLUDE / "fuse/fuse.h", LIB / "pkgconfig/fuse.pc", LIB / "pkgconfig/fuse-t.pc"]
        if not package:
            required.extend([INCLUDE / "fuse3/fuse.h", INCLUDE / "fuse3/fuse_lowlevel.h"])
        for path in required:
            if not path.is_file():
                raise RuntimeError(f"Missing FUSE build input {path}")
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        observed["error"] = str(error)
    return capability("macos.fuse-build-inputs", {"libraries": libraries}, observed,
                      "error" not in observed, observed.get("error", ""))
