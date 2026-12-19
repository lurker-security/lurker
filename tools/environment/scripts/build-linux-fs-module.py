#!/usr/bin/env python3
"""Stage the unmodified Linux UFS or NTFS3 module with the required write support."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common/src"))
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.linux_kernel import matching_release
from lurker_lab.common.recipes.component_proof import trusted_path


# https://cdn.kernel.org/pub/linux/kernel/v{major}.x/sha256sums.asc
ARCHIVES = {
    "6.12.122": "9996dbb27157f37ead16b49d64fef540a5a49e87165aeb129dd088d1dfc18f3a",
    "6.18.67": "5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c",
    "7.3": "87363c24f10e06321eb362765521094e94471f6bff8bce2d6b3e40f39f004953",
    "7.3.4": "b11b6df8295e8e991ff040b71aaa4994a8b55caa23b6b092907f195b5840fd1f",
    "7.3.5": "8f293f83d54f0b7b9be56863ebc5e4ea79d73e530b4ae55c572be97ef39f0990",
    "7.3.8": "92e118f37ec9971bb20f91144cc5907fac4af7899f60109681ce2462e0e22eec",
    "7.3.9": "0b4e36affa68dcfe85fee4575e1760060fbf5d47b1794d63f9509c1a5dcc34ae",
}
OPTIONS = {"ufs": ("UFS_FS_WRITE",), "ntfs3": ("NTFS3_LZX_XPRESS", "NTFS3_FS_POSIX_ACL")}


def upstream_version(release, signature):
    # Ubuntu's ABI number hides the stable patch level in uname -r.
    version = re.split(r"[-+]", release, maxsplit=1)[0]
    if signature.startswith("Ubuntu "):
        _, abi, upstream = signature.split()
        if re.sub(r"-(\d+)\.\d+-", r"-\1-", abi) != release:
            raise ValueError("Ubuntu kernel signature does not match the running kernel")
        version = upstream
    if version.count(".") == 2:
        version = version.removesuffix(".0")
    if version not in ARCHIVES:
        raise ValueError(f"Provide the matching kernel source or pin the upstream release for {release}")
    return version


def copy_sources(cohort, work, cache, filesystem):
    # Prefer the full source linked by the kernel package, e.g. on openSUSE.
    native = cohort / "source/fs" / filesystem
    if (native / "super.c").is_file():
        for path in native.rglob("*"):
            if path.name == "Makefile" or path.suffix in {".c", ".h"}:
                trusted_path(path)
                target = work / path.relative_to(native)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
        return
    signature = Path("/proc/version_signature")
    version = upstream_version(cohort.name, signature.read_text() if signature.is_file() else "")
    url = f"https://cdn.kernel.org/pub/linux/kernel/v{version.split('.')[0]}.x/linux-{version}.tar.xz"
    archive = fetch_pinned({"url": url, "sha256": ARCHIVES[version]}, cache or work / "downloads")
    subprocess.run(["tar", "-xJf", archive, "--strip-components=3", "-C", work, f"linux-{version}/fs/{filesystem}"],
                   check=True, timeout=300)


def build_options(filesystem, config):
    # https://docs.kernel.org/kbuild/modules.html. External builds use the
    # installed autoconf.h, so enable the same options for C as for make.
    driver = f"CONFIG_{filesystem.upper()}_FS"
    if driver + "=y" in config.splitlines():
        raise ValueError(f"A module cannot replace the running kernel's built-in {filesystem} driver")
    enabled = ["CONFIG_" + option for option in OPTIONS[filesystem]]
    defines = " ".join("-D" + key + "=1" for key in [driver + "_MODULE", *enabled])
    options = [driver + "=m", *(key + "=y" for key in enabled), "KCFLAGS=" + defines]
    compiler = re.search(r'^CONFIG_CC_VERSION_TEXT="(gcc-\d+) ', config, re.MULTILINE)
    if compiler:
        options.append(f"CC={compiler[1]}")
    return options


def build(output, cache, jobs, filesystem):
    release = os.uname().release
    cohort = Path("/lib/modules") / release
    headers = cohort / "build"
    trusted_path(headers / "Makefile")
    if (headers / "include/config/kernel.release").read_text().strip() != release:
        raise ValueError(f"Install the matching kernel headers for {release}")
    options = build_options(filesystem, (headers / ".config").read_text())
    if output.exists() or output.is_symlink():
        raise ValueError("Use a new output directory")
    with tempfile.TemporaryDirectory(prefix=f".{filesystem}-", dir=output.parent) as scratch:
        work = Path(scratch)
        copy_sources(cohort, work, cache, filesystem)
        subprocess.run(["make", "-C", headers, f"-j{jobs}", f"M={work}", *options, "modules"],
                       check=True, timeout=600)
        module = work / f"{filesystem}.ko"
        subprocess.run(["strip", "--strip-debug", module], check=True, timeout=30)
        name = subprocess.check_output(["modinfo", "-F", "name", module], text=True, timeout=30)
        vermagic = subprocess.check_output(["modinfo", "-F", "vermagic", module], text=True, timeout=30)
        if name.strip() != filesystem or not matching_release(vermagic, release):
            raise ValueError(f"{filesystem} module does not match {release}")
        staged = work / "stage"
        (staged / "modules").mkdir(parents=True)
        module.rename(staged / "modules" / module.name)
        staged.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--filesystem", choices=OPTIONS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0 or args.jobs < 1:
        parser.error("Build on Linux as a normal user with positive --jobs")
    build(args.output.absolute(), args.cache, args.jobs, args.filesystem)
