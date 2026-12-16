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
from lurker_lab.common.downloads import extract_sdk, fetch_pinned


# linux_hammer2 1.0.156 and hammer2-utils 0.5.0 (including its Cargo.lock).
SOURCES = {
    "jdmanring/linux_hammer2": ("84b431b67b26e8f0f56f23455ac063be52e31757", 3807593,
                               "39e7e41a889cf3ef700179fbd18d640c5fd26ed2fe54b998cb16ae677eb65f10"),
    "kusumi/hammer2-utils": ("359b25bc2bb5d81e0bdbb5d48439314d80d13086", 54522,
                            "d983a7ebe1cd8f7ac6f5353fec30fb4dd25026cb44d52a397880878f48481fdb"),
}


def check_release(release):
    version = re.match(r"^(\d+)\.(\d+)\.", release)
    if not version or tuple(map(int, version.groups())) < (7, 3):
        raise ValueError(f"HAMMER2 requires Linux 7.3 or newer with matching headers. Running {release}.")


def build(output, cache, jobs):
    release = os.uname().release
    check_release(release)
    if output.exists() or output.is_symlink():
        raise ValueError("Use a new output directory")
    with tempfile.TemporaryDirectory(prefix=".hammer2-", dir=output.parent) as scratch:
        work = Path(scratch)
        for repo, (commit, size, digest) in SOURCES.items():
            url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
            archive = fetch_pinned({"url": url, "bytes": size, "sha256": digest}, cache)
            project = repo.split("/")[1]
            extract_sdk(archive, work / project, root=f"{project}-{commit}")
        driver = work / "linux_hammer2"
        subprocess.run(["make", f"-j{jobs}", f"KDIR=/lib/modules/{release}/build"],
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
        staged = work / "stage"
        (staged / "modules").mkdir(parents=True)
        (staged / "sbin").mkdir()
        module = driver / "src/sys/fs/hammer2/hammer2.ko"
        subprocess.run(["strip", "--strip-debug", module], check=True, timeout=30)
        module.rename(staged / "modules/hammer2.ko")
        formatter.rename(staged / "sbin/newfs_hammer2")
        staged.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0 or args.jobs < 1:
        parser.error("Build on Linux as a normal user with positive --jobs")
    build(args.output.absolute(), args.cache, args.jobs)
