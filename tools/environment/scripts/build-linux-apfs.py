#!/usr/bin/env python3
"""Build the upstream APFS module and mkapfs in a private staging directory."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.linux_kernel import matching_release


# linux-apfs-rw v0.3.22 and apfsprogs v0.2.1, pinned to their release commits.
DRIVER = "80f5db04ecd3b240fee4c67829a5b5465f11f63f"
TOOLS = "3721463ba7f539e532907bc1d10ed5b9a97d0449"
SOURCES = {
    "linux-apfs-rw": (DRIVER, 198022, "3dc61144b6ad5564ed8bf8c4911c01bf24cbaa31d832ea7d78371e87998c43b4"),
    "apfsprogs": (TOOLS, 211931, "5cda1bf9678dc2ad9c99c77e243cc31d4941f1b873fc6b596b787fe176bfd08e"),
}


def check_module(module, release):
    def field(key):
        return subprocess.check_output(["modinfo", "-F", key, module], text=True, timeout=30).strip()

    if field("name") != "apfs" or not matching_release(field("vermagic"), release):
        raise ValueError(f"Expected an apfs module for {release}")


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
        for project, (commit, size, digest) in SOURCES.items():
            url = f"https://codeload.github.com/linux-apfs/{project}/tar.gz/{commit}"
            archive = fetch_pinned({"url": url, "bytes": size, "sha256": digest}, cache)
            extract_sdk(archive, work / project, root=f"{project}-{commit}")

        driver = work / "linux-apfs-rw"
        formatter = work / "apfsprogs/mkapfs"
        # Use upstream's version header and kbuild, preserving read-only defaults.
        subprocess.run(["./genver.sh"], cwd=driver, check=True, timeout=30)
        subprocess.run(["make", f"-j{jobs}", "-C", headers, f"M={driver}", "APFS_CONFIG=", "modules"],
                       check=True, timeout=600)
        subprocess.run(["make", f"-j{jobs}", "-C", formatter, f"GIT_COMMIT={TOOLS[:8]}"],
                       check=True, timeout=180)
        subprocess.run(["strip", "--strip-debug", driver / "apfs.ko"], check=True, timeout=30)
        check_module(driver / "apfs.ko", release)
        check_formatter(formatter / "mkapfs", work / "test.img")
        staged = work / "stage"
        (staged / "modules").mkdir(parents=True)
        (staged / "sbin").mkdir()
        (driver / "apfs.ko").rename(staged / "modules/apfs.ko")
        (formatter / "mkapfs").rename(staged / "sbin/mkapfs")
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
