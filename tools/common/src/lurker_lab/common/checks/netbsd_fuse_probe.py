"""Verify NetBSD access-policy symbols and the native mappings that supply them."""

import ctypes
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from lurker_lab.common.records import atomic_json, sha256_file
from .probe_commands import ProbeCommands
from .probes import capability
from lurker_lab.common.recipes.component_proof import trusted_path


LIBRARIES = {"libpuffs.so.2": ("puffs_access_abi_version", 1),
             "libperfuse.so.0": ("perfuse_access_cache_version", 1),
             "librefuse.so.2": ("refuse_access_policy_version", 2)}
CHILD = "import sys; sys.path.insert(0,sys.argv.pop(1)); from lurker_lab.common.checks.netbsd_fuse_probe import main; raise SystemExit(main())"


def mapped_symbol(output, address, expected):
    """Match the function address to one executable native file mapping."""
    matches = []
    for line in output.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or not re.fullmatch(r"[0-9a-fA-F]+-[0-9a-fA-F]+", fields[0]):
            continue
        first, last = (int(value, 16) for value in fields[0].split("-"))
        if first <= address < last:
            if "x" not in fields[1] or not fields[5].startswith("/"):
                raise ValueError("NetBSD access symbol does not map to an executable native file")
            path = Path(fields[5])
            expected = expected.resolve(strict=True)
            if not re.fullmatch(r"[0-9a-fA-F]+:[0-9a-fA-F]+", fields[3]) or not fields[4].isdigit():
                raise ValueError("NetBSD mapped library has incomplete file identity")
            info = expected.stat()
            device = tuple(int(value, 16) for value in fields[3].split(":"))
            if device != (os.major(info.st_dev), os.minor(info.st_dev)) or info.st_ino != int(fields[4]):
                raise ValueError("NetBSD mapped library device or inode differs from its current file")
            if path.exists() and path.resolve(strict=True) != expected:
                raise ValueError("NetBSD access symbol maps to a different native library")
            # Native kinfo_vmentry paths can be truncated. Device and inode
            # identify the actual mapped file independently of its display path.
            matches.append(expected)
    if len(matches) != 1:
        raise ValueError("NetBSD access symbol has no unique native executable mapping")
    return matches[0]


def native(directory="/usr/pkg/libexec/lurker/netbsd", *, administrator=True):
    if platform.system() != "NetBSD":
        raise ValueError("the native FUSE library check requires NetBSD")
    libraries, functions = {}, {}
    for name, (symbol, version) in LIBRARIES.items():
        path = Path(directory) / name
        if administrator:
            trusted_path(path)
            if path.resolve(strict=True) != path:
                raise ValueError("NetBSD package providers must not be redirected")
        elif path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
            raise ValueError("private NetBSD library must be a regular builder-owned file")
        library = ctypes.CDLL(str(path))
        function = getattr(library, symbol)
        function.argtypes = []
        function.restype = ctypes.c_uint
        observed = function()
        if observed != version:
            raise ValueError("NetBSD native FUSE access-policy version differs: " + name)
        libraries[name] = library
        functions[name] = (function, observed)
    output = subprocess.check_output(["/usr/bin/pmap", "-l", str(os.getpid())], text=True, timeout=30)
    result = {}
    for name, (function, observed) in functions.items():
        path = mapped_symbol(output, ctypes.cast(function, ctypes.c_void_p).value, Path(directory) / name)
        result[name] = {"symbol": LIBRARIES[name][0], "version": observed, "path": str(path),
                        "sha256": sha256_file(path), "device": path.stat().st_dev, "inode": path.stat().st_ino}
    return result


def probe(host, environment, journal):
    env = environment.copy()
    for name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_PRELOAD_32", "LD_LIBRARY_PATH_32"):
        env.pop(name, None)
    observed = None
    with tempfile.TemporaryDirectory(prefix="netbsd-libraries-", dir=journal) as directory:
        trace = ProbeCommands(Path(directory), env)
        result = trace.run("native-access-policy", [host.tools["python"], "-c", CHILD, str(Path(__file__).parents[3])])
        if result is not None and result.returncode == 0:
            observed = json.loads(result.stdout)
        record = capability("host.netbsd-fuse", {"access_policy_versions": {name: version for name, (_, version) in LIBRARIES.items()},
                                                 "native_mappings_verified": True}, {"libraries": observed}, observed is not None,
                            "Install the Lurker package with its private NetBSD providers.")
        atomic_json(Path(journal) / "netbsd-fuse-probe.json", {"schema": 1, "capability": record, "commands": trace.records})
    return record


def main():
    print(json.dumps(native(), sort_keys=True))
    return 0
