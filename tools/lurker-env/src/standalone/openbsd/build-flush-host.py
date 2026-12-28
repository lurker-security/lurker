#!/usr/bin/env python3
"""Rebuild the OpenBSD host transport against a verified LKL library and SDK.

No formatter, device registration, FUSE mount or installation is performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import time


SCRIPT = Path(__file__).resolve()
NATIVE = SCRIPT.parents[5] / "lurker/native/openbsd/lkl"
DEPENDENCIES = SCRIPT.parents[5] / "tools/lurker-env/src/lurker_env/common/dependencies"
OPENBSD = json.loads((DEPENDENCIES / "openbsd-lkl.json").read_bytes())
SOURCE = OPENBSD["virtio_blk_sha256"]
PATCH = OPENBSD["patches"]["flush.patch"]


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def host_objects(directory):
    line = (directory / ".liblkl-in.o.cmd").read_text().split(" := ", 1)[1].splitlines()[0]
    original = shlex.split(line)
    if original[:3] != ["/usr/bin/ld", "-r", "-o"]:
        raise RuntimeError("Unexpected baseline linker command")
    objects = [Path(name) for name in original[4:]]
    if (len(objects) != 9 or len(set(objects)) != 9 or directory / "virtio_blk.o" not in objects
            or any(path.parent != directory or path.is_symlink() or not path.is_file() for path in objects)):
        raise RuntimeError("Unexpected OpenBSD host objects")
    return objects


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True,
                        help="Source tree from an adapted build-openbsd-lkl.py library build")
    parser.add_argument("--library-sha256", required=True, help="Expected digest of the baseline tools/lkl/liblkl.a")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if platform.system() != "OpenBSD" or platform.machine() not in ("amd64", "x86_64"):
        parser.error("Run on native OpenBSD amd64")
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        parser.error("Run as an unprivileged login user")
    source = args.baseline.resolve(strict=True)
    lib = source / "tools/lkl"
    library = lib / "liblkl.a"
    if library.is_symlink() or not library.is_file() or sha(library) != args.library_sha256:
        parser.error("Baseline liblkl.a does not match the expected SHA-256")
    if sha(lib / "lib/virtio_blk.c") != SOURCE or sha(NATIVE / "flush.patch") != PATCH:
        parser.error("Unexpected transport source or flush patch")

    out = args.output.absolute()
    out.mkdir(mode=0o700)
    env = {"HOME": str(Path.home()), "PATH": "/bin:/usr/bin:/usr/local/bin", "LC_ALL": "C"}
    inputs = [SCRIPT, NATIVE / "flush.patch", NATIVE / "flush-codec-control.c",
              lib / "lib/lkl.o", lib / "lib/liblkl-in.o", lib / "lib/.liblkl-in.o.cmd"]
    include = lib / "include"
    sdk = {str(p.relative_to(include)): sha(p) for p in include.rglob("*") if p.is_file()}
    if not sdk:
        parser.error("Missing generated SDK")
    receipt = {
        "started": time.time(), "scope": "host-only transport codec/library/RAM checks, no device registration/mount/format/install",
        "baseline_sha256": args.library_sha256, "inputs": {str(path): sha(path) for path in inputs},
        "generated_sdk": sdk, "commands": [],
    }
    (out / "inputs-before-execution.json").write_text(json.dumps(receipt, indent=2) + "\n")

    def run(argv, name, cwd=None):
        receipt["commands"].append({"name": name, "argv": [str(x) for x in argv]})
        (out / "progress.json").write_text(json.dumps(receipt, indent=2) + "\n")
        with (out / (name + ".stdout")).open("xb") as stdout, (out / (name + ".stderr")).open("xb") as stderr:
            subprocess.run(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr, check=True)

    # Verify original object membership before re-linking the host objects.
    for name in ("lkl.o", "liblkl-in.o"):
        with subprocess.Popen(["/usr/local/bin/gar", "p", library, name], stdout=subprocess.PIPE) as process:
            digest = hashlib.file_digest(process.stdout, "sha256").hexdigest()
        if process.returncode != 0 or digest != sha(lib / "lib" / name):
            raise RuntimeError("Baseline archive member mismatch for " + name)
    objects = host_objects(lib / "lib")
    receipt["host_objects"] = {str(path): sha(path) for path in objects}
    linker = ["/usr/bin/ld", "-r", "-o"]
    run([*linker, out / "baseline-host-recheck.o", *objects], "relink-baseline")
    if sha(out / "baseline-host-recheck.o") != sha(lib / "lib/liblkl-in.o"):
        raise RuntimeError("Baseline host objects do not reproduce the archive member")

    # Apply the verified patch in a private one-file tree. Leave the baseline intact.
    tree = out / "source/tools/lkl/lib"
    tree.mkdir(parents=True)
    (tree / "virtio_blk.c").write_bytes((lib / "lib/virtio_blk.c").read_bytes())
    run(["/usr/bin/patch", "-p1", "-i", NATIVE / "flush.patch"], "apply-host-patch", out / "source")
    compiler = ["/usr/local/bin/egcc", "-include", "endian.h", "-I" + str(source.parent / "openbsd-include"),
                "-I" + str(include), "-I" + str(lib / "lib"), "-fPIC", "-pthread", "-Wall", "-g", "-O2",
                "-Wextra", "-Wno-unused-parameter", "-Wno-missing-field-initializers", "-fno-strict-aliasing",
                "-DBUILD_STR(s)=#s"]
    run([*compiler, "-c", tree / "virtio_blk.c", "-o", out / "virtio_blk.o"], "compile-transport")
    revised = [out / "virtio_blk.o" if p.name == "virtio_blk.o" else p for p in objects]
    run([*linker, out / "liblkl-in.o", *revised], "relink-host")
    run(["/usr/local/bin/gar", "rcs", out / "liblkl-flush.a", out / "liblkl-in.o", lib / "lib/lkl.o"],
        "archive-library")
    run([compiler[0], "-I" + str(tree), *compiler[1:], NATIVE / "flush-codec-control.c", "-o", out / "flush-codec"],
        "compile-codec")
    run([out / "flush-codec"], "run-codec")
    if sha(library) != args.library_sha256 or any(sha(include / name) != digest for name, digest in sdk.items()):
        raise RuntimeError("The baseline or generated SDK changed during the check")
    receipt.update(library_sha256=sha(out / "liblkl-flush.a"), kernel_object_sha256=sha(lib / "lib/lkl.o"),
                   host_member_sha256=sha(out / "liblkl-in.o"), codec_sha256=sha(out / "flush-codec"),
                   patched_source_sha256=sha(tree / "virtio_blk.c"), finished=time.time(), status="passed",
                   baseline_and_generated_abi_unchanged=True)
    (out / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({key: receipt[key] for key in ("status", "library_sha256", "kernel_object_sha256",
                                                   "codec_sha256", "baseline_and_generated_abi_unchanged")}, indent=2))


if __name__ == "__main__":
    main()
