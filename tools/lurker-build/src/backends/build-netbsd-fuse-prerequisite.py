#!/usr/bin/env python3
"""Build private NetBSD FUSE libraries and the package relay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[4]
DEPENDENCIES = ROOT / "tools/lurker-build/src/lurker_build/common/dependencies"
NETBSD = json.loads((DEPENDENCIES / "netbsd.json").read_bytes())
FUSE = json.loads((DEPENDENCIES / "netbsd-fuse.json").read_bytes())
REVISION = FUSE["revision"]
PATCH = ROOT / "lurker/native/netbsd/fuse-access.patch"
PATCH_SHA256 = FUSE["patches"][PATCH.name]
RELAY_PATCH = PATCH.with_name("perfuse-private.patch")
RELAY_PATCH_SHA256 = FUSE["patches"][RELAY_PATCH.name]
CRYFS_PATCH = PATCH.with_name("cryfs-sync.patch")
PATCHES = (PATCH, RELAY_PATCH, CRYFS_PATCH)
SOURCE_SHA256 = FUSE["sources"]
PATCHED_SHA256 = FUSE["patched"]
FEATURES = {"libpuffs.so.2": ("puffs_access_abi_version",),
            "libperfuse.so.0": ("perfuse_access_cache_version",),
            "librefuse.so.2": ("refuse_access_policy_version", "refuse_cryfs_sync_version")}
VERSIONS = {"puffs_access_abi_version": 1, "perfuse_access_cache_version": 1,
            "refuse_access_policy_version": 2, "refuse_cryfs_sync_version": 1}
PROBE = """
import ctypes, json, sys
result = {}
for name, symbols in json.loads(sys.argv[2]).items():
    library = ctypes.CDLL(sys.argv[1] + '/' + name)
    for symbol in symbols:
        function = getattr(library, symbol)
        function.argtypes = []
        function.restype = ctypes.c_uint
        result[symbol] = function()
print(json.dumps(result))
"""
LIBRARIES = [
    ("puffs", "libpuffs.so.2", "puffs.c callcontext.c creds.c dispatcher.c flush.c framebuf.c null.c opdump.c paths.c pnode.c requests.c subr.c suspend.c".split(), ["-lpthread", "-lutil"]),
    ("perfuse", "libperfuse.so.0", "perfuse.c ops.c subr.c debug.c".split(), ["-lpuffs"]),
    ("refuse", "librefuse.so.2", "refuse.c refuse_compat.c refuse_log.c refuse_lowlevel.c refuse_opt.c refuse_signals.c".split()
     + ["refuse/" + name + ".c" for name in "buf chan fs legacy poll session v11 v21 v22 v25 v26 v30 v32".split()], ["-lpuffs", "-lpthread", "-lutil"]),
]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, log, *, cwd=None, env=None):
    with log.open("ab") as stream:
        result = subprocess.run(argv, cwd=cwd, env=env, stdout=stream,
                                stderr=subprocess.STDOUT, timeout=180)
    if result.returncode:
        raise ValueError(f"native command failed ({result.returncode}); inspect {log}")


def acquire(cache, sources):
    source = cache / REVISION
    source.mkdir(parents=True, exist_ok=True)
    for name, expected in sources.items():
        path = source / name
        if path.is_symlink():
            raise ValueError("source cache symlink: " + str(path))
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            request = urllib.request.Request(
                f"https://raw.githubusercontent.com/NetBSD/src/{REVISION}/{name}",
                headers={"User-Agent": "NetBSD-native-prerequisite-builder"})
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("source download checksum differs: " + name)
            path.write_bytes(data)
        if not path.is_file() or digest(path) != expected:
            raise ValueError("source cache checksum differs: " + name)
    return source


def check_cryfs_sync(root, files, compiled, dependencies, objects, log):
    # Recompile refuse.c inside the control to exercise its static callbacks.
    # Use the same objects and private puffs library as the shipped provider.
    control = PATCH.with_name("cryfs-sync-control.c")
    others = [obj for name, obj in zip(files, compiled) if name != "refuse.c"]
    run(["/usr/bin/cc", "-O2", "-D_KERNTYPES", "-D_REENTRANT", "-I" + str(root),
         "-I" + str(root.parent / "libpuffs"), str(control), *others,
         "-L" + str(objects), *dependencies, "-o", str(objects / "cryfs")], log)
    os.link(objects / "cryfs", objects / "mount.exfat-fuse")
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(objects)
    for program in ("cryfs", "mount.exfat-fuse"):
        run([str(objects / program), program], log, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--private", action="store_true", required=True, help="Build only private package providers")
    args = parser.parse_args()
    sources = SOURCE_SHA256 | FUSE["relay_sources"]
    patched = PATCHED_SHA256 | FUSE["relay_patched"] | FUSE["cryfs_patched"]
    if (platform.system(), platform.release(), platform.machine()) != ("NetBSD", NETBSD["release"], NETBSD["architecture"]):
        parser.error(f"private FUSE providers target NetBSD {NETBSD['release']} {NETBSD['architecture']}")
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        parser.error("output must not already exist")
    parent = output.parent
    metadata = parent.stat()
    if parent.resolve() != parent or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
        parser.error("output parent must be real, owned by the builder and not group/world writable")
    for patch in PATCHES:
        if patch.is_symlink() or digest(patch) != FUSE["patches"][patch.name]:
            parser.error("NetBSD provider patch checksum differs: " + patch.name)
    if digest("/usr/include/puffs.h") != SOURCE_SHA256["lib/libpuffs/puffs.h"]:
        parser.error("installed public puffs ABI header differs from the selected native source")
    cache = args.cache.absolute()
    cache.mkdir(parents=True, exist_ok=True)
    source = acquire(cache, sources)
    with tempfile.TemporaryDirectory(prefix=".netbsd-fuse-", dir=parent) as temporary:
        work = Path(temporary)
        build_source = work / "source"
        for name, expected in sources.items():
            target = build_source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
            if digest(target) != expected:
                raise ValueError("copied native source checksum differs: " + name)
        log = work / "build.log"
        for patch in PATCHES:
            run(["/usr/pkg/bin/gpatch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch)],
                log, cwd=build_source)
            if patch == PATCH:
                for name, expected in PATCHED_SHA256.items():
                    if digest(build_source / name) != expected:
                        raise ValueError("native access patch output differs: " + name)
        for name, expected in patched.items():
            if digest(build_source / name) != expected:
                raise ValueError("patched native source checksum differs: " + name)
        objects = work / "objects"
        objects.mkdir()
        for library, soname, files, dependencies in LIBRARIES:
            root = build_source / "lib" / ("lib" + library)
            compiled = []
            for name in files:
                target = objects / (library + "-" + name.replace("/", "-") + ".o")
                run(["/usr/bin/cc", "-O2", "-g", "-fPIC", "-D_KERNTYPES", "-D_REENTRANT",
                     "-I" + str(root), "-I" + str(build_source / "lib/libpuffs"),
                     "-c", str(root / name), "-o", str(target)], log)
                compiled.append(str(target))
            run(["/usr/bin/cc", "-shared", "-Wl,-soname," + soname,
                 "-o", str(objects / soname), *compiled, "-L" + str(objects), *dependencies], log)
            if library == "puffs":
                (objects / "libpuffs.so").symlink_to(soname)
            if library == "refuse":
                check_cryfs_sync(root, files, compiled, dependencies, objects, log)
        published = work / "published"
        published.mkdir(mode=0o755)
        for name in FEATURES:
            shutil.copyfile(objects / name, published / name)
            (published / name).chmod(0o755)
        relay = build_source / "usr.sbin/perfused"
        run(["/usr/bin/cc", "-O2", "-D_KERNTYPES", "-o", str(published / "perfused"),
             "perfused.c", "msg.c", "debug.c", str(objects / "libperfuse.so.0"),
             str(objects / "libpuffs.so.2")], log, cwd=relay)
        (published / "perfused").chmod(0o755)
        # A separate native process ensures its dependencies load from this exact
        # build, independently of libraries already mapped by the builder.
        environment = os.environ.copy()
        environment["LD_LIBRARY_PATH"] = str(published)
        features = json.loads(subprocess.check_output(
            [sys.executable, "-c", PROBE, str(published), json.dumps(FEATURES)],
            env=environment, text=True, timeout=30))
        if features != VERSIONS:
            raise ValueError("private FUSE provider capabilities differ")
        shutil.copytree(build_source, published / "source")  # Retain upstream notices and exact sources.
        shutil.copyfile(PATCH, published / "applied.patch")
        shutil.copyfile(RELAY_PATCH, published / RELAY_PATCH.name)
        shutil.copyfile(CRYFS_PATCH, published / CRYFS_PATCH.name)
        shutil.copyfile(log, published / "build.log")
        manifest = {"schema": 1, "kind": "netbsd-private-fuse", "os": platform.system(),
                    "release": platform.release(), "architecture": platform.machine(),
                    "upstream": "https://github.com/NetBSD/src", "upstream_commit": REVISION,
                    "patch_sha256": PATCH_SHA256, "relay_patch_sha256": RELAY_PATCH_SHA256,
                    "cryfs_patch_sha256": FUSE["patches"][CRYFS_PATCH.name],
                    "original_sources": sources, "patched_sources": patched, "features": features,
                    "perfused_sha256": digest(published / "perfused"),
                    "compiler": subprocess.check_output(["/usr/bin/cc", "--version"], text=True).splitlines()[0],
                    "sdk_headers": {name: digest(name) for name in ["/usr/include/puffs.h", "/usr/include/fs/puffs/puffs_msgif.h", "/usr/include/sys/vnode.h", "/usr/include/sys/stat.h"]},
                    "libraries": {name: digest(published / name) for name in FEATURES}}
        (published / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        published.rename(output)
    print(json.dumps({"status": "built-private-providers", "output": str(output),
                      "manifest_sha256": digest(output / "manifest.json"),
                      "libraries": manifest["libraries"]}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("NetBSD native FUSE prerequisite build failed: " + str(error), file=sys.stderr)
        sys.exit(1)
