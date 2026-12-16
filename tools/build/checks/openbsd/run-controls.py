#!/usr/bin/env python3
"""Run native OpenBSD LKL component checks without mounting or installing."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import time


SCRIPT = Path(__file__).resolve()
NATIVE = SCRIPT.parents[4] / "lurker/native/openbsd/lkl"
CONTROLLER = SCRIPT.parents[4] / "tools/lurker-lab/scripts/prerequisites/build-openbsd-lkl.py"
CONTROLS = ("caller", "abi", "credential", "disk", "shutdown")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_control(name, source, output, environment, producer):
    binary = output / (name + "-control")
    compiler = ["/usr/local/bin/egcc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-parameter", "-pie", "-Wl,-z,noexecstack",
                "-I" + str(source.parent / "openbsd-include"), "-I" + str(source / "tools/lkl/include"),
                "-I" + str(NATIVE), str(NATIVE / (name + "-control.c"))]
    if name == "credential":
        compiler.append(str(source / "tools/lkl/liblkl.a"))
    compiler += ["-lpthread", "-o", str(binary)]
    with (output / (name + "-compile.stdout")).open("xb") as stdout, \
            (output / (name + "-compile.stderr")).open("xb") as stderr:
        process = subprocess.run(compiler, env=environment, stdout=stdout, stderr=stderr)
    result = {"name": name, "command": compiler, "compile_returncode": process.returncode}
    if process.returncode:
        return result

    result["binary_sha256"] = sha(binary)
    header = subprocess.check_output(["/usr/local/bin/greadelf", "-l", str(binary)], text=True)
    (output / (name + "-readelf.txt")).write_text(header)
    if "/usr/libexec/ld.so" not in header:
        raise RuntimeError("Unexpected native interpreter for " + name)
    command = [str(binary)]
    if name in ("credential", "disk"):
        command.append(str(output / (name + "-fixture")))
    result.update(producer.run_build(command, output, environment, output / (name + "-run.log"), 45))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True,
                        help="Source tree from an adapted build-openbsd-lkl.py library build")
    parser.add_argument("--library-sha256", required=True, help="Expected digest of the baseline tools/lkl/liblkl.a")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controls", required=True, help="Comma-separated selection from " + ", ".join(CONTROLS))
    args = parser.parse_args(argv)
    if platform.system() != "OpenBSD" or platform.machine() not in ("amd64", "x86_64"):
        parser.error("Run on native OpenBSD amd64")
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        parser.error("Run as an unprivileged login user")
    names = args.controls.split(",")
    if not set(names) <= set(CONTROLS) or len(names) != len(set(names)):
        parser.error("Select each known control at most once")
    if "credential" in names and not set(os.getgroups()) - {os.getgid()}:
        parser.error("The credential control requires a supplementary group")
    source = args.baseline.resolve(strict=True)
    library = source / "tools/lkl/liblkl.a"
    if library.is_symlink() or not library.is_file() or sha(library) != args.library_sha256:
        parser.error("Baseline liblkl.a does not match the expected SHA-256")

    spec = importlib.util.spec_from_file_location("producer", CONTROLLER)
    producer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(producer)
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    environment = {"HOME": str(Path.home()), "PATH": "/bin:/usr/bin:/usr/local/bin", "LC_ALL": "C"}
    headers = ("fuse/fuse.h", "fuse/fuse_common.h", "sys/sysctl.h", "sys/proc.h",
               "sys/mount.h", "sys/stat.h", "sys/errno.h", "sys/fcntl.h")
    inputs = [SCRIPT, *(path for path in NATIVE.iterdir() if path.is_file())]
    receipt = {
        "started": time.time(), "uid": os.getuid(),
        "scope": "native primitives/RAM only, no host disk registration, FUSE mount, formatter or install",
        "library_sha256": args.library_sha256, "inputs": {path.name: sha(path) for path in inputs},
        "controller_sha256": sha(CONTROLLER), "environment": environment,
        "native_headers": {name: sha(Path("/usr/include") / name) for name in headers},
        "tools": {name: sha(Path("/usr/local/bin") / name) for name in ("egcc", "greadelf")},
    }
    (output / "inputs-before-execution.json").write_text(json.dumps(receipt, indent=2) + "\n")
    receipt["host_mounts_before"] = subprocess.check_output(["/sbin/mount"], text=True)
    results = [run_control(name, source, output, environment, producer) for name in names]
    receipt["results"] = results
    receipt["finished"] = time.time()
    receipt["host_mounts_after"] = subprocess.check_output(["/sbin/mount"], text=True)
    receipt["library_sha256_after"] = sha(library)
    passed = (all(item.get("returncode") == 0 and not item["timed_out"] for item in results)
              and receipt["host_mounts_before"] == receipt["host_mounts_after"]
              and receipt["library_sha256_after"] == args.library_sha256)
    receipt["status"] = "passed" if passed else "failed"
    (output / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"output": str(output), "status": receipt["status"], "results": results}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
