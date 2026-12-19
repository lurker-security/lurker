#!/usr/bin/env python3
"""Stage unmodified OpenZFS modules and native utilities for the running kernel."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.linux_kernel import matching_release


# The upstream release archive includes configure and supports Linux through 7.3.
RELEASE = "zfs-2.4.5"
SOURCE = {
    "url": f"https://github.com/openzfs/zfs/releases/download/{RELEASE}/{RELEASE}.tar.gz",
    "bytes": 35165348,
    "sha256": "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec",
}
UTILITIES = ("zfs", "zpool", "zdb", "mount.zfs")


def check_module(path, release):
    def field(key):
        return subprocess.check_output(["modinfo", "-F", key, path], text=True, timeout=30).strip()

    if field("name") != path.stem or not matching_release(field("vermagic"), release):
        raise ValueError(f"Expected a {path.stem} module for {release}")


def check_utility(path):
    dynamic = subprocess.check_output(["readelf", "-d", path], text=True, timeout=30)
    private = ("(RPATH)", "(RUNPATH)", "[libzfs", "[libzpool", "[libuutil", "[libnvpair")
    for line in dynamic.splitlines():
        if any(field in line for field in private) or ("(NEEDED)" in line and "/" in line):
            raise ValueError(f"{path.name} requires a private library path or unstaged OpenZFS library")


def kernel_paths(cohort):
    headers = cohort / "build"
    source = cohort / "source" if (cohort / "source").is_dir() else headers
    if (headers / "include/config/kernel.release").read_text().strip() != cohort.name:
        raise ValueError(f"Install the matching kernel headers for {cohort.name}")
    return source, headers


def build(output, cache, jobs):
    if output.exists() or output.is_symlink():
        raise ValueError("Use a new output directory")
    release = os.uname().release
    source, headers = kernel_paths(Path("/lib/modules") / release)
    with tempfile.TemporaryDirectory(prefix=".zfs-", dir=output.parent) as scratch:
        work = Path(scratch)
        tree = work / RELEASE
        extract_sdk(fetch_pinned(SOURCE, cache or work / "downloads"), tree, root=RELEASE)
        # Link OpenZFS libraries into the four tools. Never install upstream
        # services, module autoload rules, shared libraries or boot hooks.
        subprocess.run(["./configure", f"--with-linux={source}", f"--with-linux-obj={headers}",
                        "--prefix=/usr/local", "--sysconfdir=/etc", "--disable-shared", "--enable-static",
                        "--disable-pyzfs", "--without-python", "--disable-pam", "--disable-sysvinit",
                        "--disable-systemd", "--disable-nls", f"TEST_JOBS={jobs}"],
                       cwd=tree, check=True, timeout=1800)
        for targets in (UTILITIES, ("-C", "module")):
            subprocess.run(["make", "-s", f"-j{jobs}", *targets], cwd=tree, check=True, timeout=2400)

        stage = work / "stage"
        (stage / "modules").mkdir(parents=True)
        (stage / "sbin").mkdir()
        for name in ("spl.ko", "zfs.ko"):
            path = tree / "module" / name
            subprocess.run(["strip", "--strip-debug", path], check=True, timeout=60)
            check_module(path, release)
            path.rename(stage / "modules" / name)
        for name in UTILITIES:
            path = tree / name
            subprocess.run(["strip", "--strip-unneeded", path], check=True, timeout=60)
            check_utility(path)
            path.rename(stage / "sbin" / name)
        stage.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0 or args.jobs < 1:
        parser.error("Build on Linux as a normal user with positive --jobs")
    build(args.output.absolute(), args.cache, args.jobs)
