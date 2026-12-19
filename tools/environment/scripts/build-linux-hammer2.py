#!/usr/bin/env python3
"""Build the upstream HAMMER2 module and newfs_hammer2 without installing either."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
from lurker_lab.common.dependencies import inputs
from lurker_lab.common.recipes.linux_experimental import prepare_sources, publish


RECIPE = inputs("linux-experimental")["hammer2"]
SOURCES = RECIPE["sources"]


def check_release(release):
    minimum = RECIPE["minimum_linux"]
    version = re.match(r"^(\d+)\.(\d+)\.", release)
    if not version or tuple(map(int, version.groups())) < tuple(map(int, minimum.split("."))):
        raise ValueError(f"HAMMER2 requires Linux {minimum} or newer with matching headers. Running {release}.")


def build(output, cache, jobs):
    release = os.uname().release
    check_release(release)
    headers = Path("/lib/modules") / release / "build"
    if not (headers / "Makefile").is_file():
        raise ValueError(f"Install the kernel headers for {release}")
    if output.exists() or output.is_symlink():
        raise ValueError("Use a new output directory")
    with tempfile.TemporaryDirectory(prefix=".hammer2-", dir=output.parent) as scratch:
        work = Path(scratch)
        prepare_sources(work, cache, SOURCES)
        driver = work / "linux_hammer2"
        subprocess.run(["make", f"-j{jobs}", f"KDIR={headers}"],
                       cwd=driver, check=True, timeout=900)
        subprocess.run(["cargo", "build", "--locked", "--release", "-j", str(jobs), "--bin", "newfs_hammer2",
                        "--target-dir", work / "target"], cwd=work / "hammer2-utils", check=True, timeout=900)
        formatter = work / "target/release/newfs_hammer2"
        image = work / "test.img"
        with image.open("xb") as stream:
            stream.truncate(1024**3)
        subprocess.run([formatter, "-L", "DATA", image], check=True, timeout=60)
        with image.open("rb") as stream:
            if int.from_bytes(stream.read(8), "little") != 0x48414D3205172011:
                raise ValueError("newfs_hammer2 did not write a HAMMER2 volume header")
        publish(work, output, SOURCES, release, driver / "src/sys/fs/hammer2/hammer2.ko", formatter)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0 or args.jobs < 1:
        parser.error("Build on Linux as a normal user with positive --jobs")
    build(args.output.absolute(), args.cache, args.jobs)
