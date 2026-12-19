#!/usr/bin/env python3
"""Build the upstream APFS module and mkapfs in a private staging directory."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
from lurker_lab.common.dependencies import inputs
from lurker_lab.common.recipes.linux_experimental import prepare_sources, publish


SOURCES = inputs("linux-experimental")["apfs"]["sources"]


def check_formatter(binary, image):
    with image.open("xb") as stream:
        stream.truncate(128 * 1024**2)
    subprocess.run([binary, image], timeout=30, check=True)
    with image.open("rb") as stream:
        stream.seek(32)
        if stream.read(4) != b"NXSB":
            raise ValueError("mkapfs did not create an APFS container")


def build(output, cache, jobs):
    release = os.uname().release
    headers = Path("/lib/modules") / release / "build"
    if not (headers / "Makefile").is_file():
        raise ValueError(f"Install the kernel headers for {release}")
    if output.exists() or output.is_symlink():
        raise ValueError("Use a new output directory")
    with tempfile.TemporaryDirectory(prefix=".apfs-", dir=output.parent) as scratch:
        work = Path(scratch)
        prepare_sources(work, cache, SOURCES)
        driver = work / "linux-apfs-rw"
        formatter = work / "apfsprogs/mkapfs"
        # Use upstream's version header and kbuild, preserving read-only defaults.
        subprocess.run(["./genver.sh"], cwd=driver, check=True, timeout=30)
        subprocess.run(["make", f"-j{jobs}", "-C", headers, f"M={driver}", "APFS_CONFIG=", "modules"],
                       check=True, timeout=600)
        subprocess.run(["make", f"-j{jobs}", "-C", formatter, f"GIT_COMMIT={SOURCES['apfsprogs']['revision'][:8]}"],
                       check=True, timeout=180)
        check_formatter(formatter / "mkapfs", work / "test.img")
        publish(work, output, SOURCES, release, driver / "apfs.ko", formatter / "mkapfs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0 or args.jobs < 1:
        parser.error("Build on Linux as a normal user with positive --jobs")
    build(args.output.absolute(), args.cache, args.jobs)
