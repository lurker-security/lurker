#!/usr/bin/env python3
"""Build the optional HAMMER2 tools and module for the selected NetBSD release."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[4]
DEPENDENCIES = ROOT / "tools/lurker-build/src/lurker_build/common/dependencies"
NETBSD = json.loads((DEPENDENCIES / "netbsd.json").read_bytes())
HAMMER2 = json.loads((DEPENDENCIES / "netbsd-hammer2.json").read_bytes())
RELEASE, ARCH = NETBSD["release"], NETBSD["architecture"]
PACKAGE = "netbsd-hammer2-" + HAMMER2["version"]
REVISION = HAMMER2["revision"]
PATCH = ROOT / "lurker/native/netbsd/hammer2-build.patch"
MODULE = f"lib/modules/{ARCH}/{RELEASE}/hammer2.kmod"
TOOLS = ("hammer2", "newfs_hammer2", "mount_hammer2", "fsck_hammer2")
SETS = f"https://cdn.netbsd.org/pub/NetBSD/NetBSD-{RELEASE}/source/sets"
ARCHIVES = {name: (f"{SETS}/{name}", digest) for name, digest in NETBSD["source_sets_sha512"].items()}
ARCHIVES["hammer2.tgz"] = (f"https://codeload.github.com/{HAMMER2['repository']}/tar.gz/{REVISION}", HAMMER2["sha512"])


def check_host():
    host = os.uname()
    if os.geteuid() == 0:
        raise ValueError("Build as an unprivileged user")
    if ((host.sysname, host.release, host.machine) != ("NetBSD", RELEASE, ARCH)
            or not host.version.startswith(f"NetBSD {RELEASE} (GENERIC) ")
            or subprocess.check_output(["/sbin/sysctl", "-n", "kern.osrevision"], text=True).strip() != NETBSD["kernel_revision"]):
        raise ValueError(f"Requires the NetBSD {RELEASE} GENERIC {ARCH} release kernel")


def extract(work, source_dir, name, *members):
    url, expected = ARCHIVES[name]
    archive = work / name
    if source_dir is None:
        subprocess.run(["/usr/pkg/bin/curl", "-q", "--proto", "=https", "--fail", "--silent",
                        "--show-error", "--retry", "2", "--connect-timeout", "20", "--max-time", "1200",
                        "--max-filesize", str(400 * 1024**2), "-o", archive, url], check=True)
    else:
        shutil.copyfile(source_dir / name, archive)
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != expected:
            raise ValueError(f"SHA512 mismatch for {name}")
    # CVS metadata in the release sets links to files outside the selected trees.
    subprocess.run(["/usr/bin/tar", "-xzf", archive, "--exclude=CVS", *members], cwd=work, check=True)
    if name != "hammer2.tgz":
        archive.unlink()


def compile_sources(work, source_dir):
    patch = work / PATCH.name
    shutil.copyfile(PATCH, patch)
    if hashlib.sha256(patch.read_bytes()).hexdigest() != HAMMER2["patches"][patch.name]:
        raise ValueError("HAMMER2 build patch checksum differs")
    extract(work, source_dir, "syssrc.tgz", "usr/src/common/include",
            *(f"usr/src/sys/arch/{arch}/include" for arch in (ARCH, "i386", "x86", "xen")),
            *(f"usr/src/sys/{subdir}" for subdir in "conf fs kern lib miscfs modules net netinet secmodel sys ufs uvm".split()))
    extract(work, source_dir, "src.tgz", "usr/src/sbin/mount")
    extract(work, source_dir, "hammer2.tgz")
    source = work / f"netbsd_hammer2-{REVISION}"
    module = source / "src/sys/fs/hammer2"
    # Use the private release headers and link the utility to base libcrypto.
    subprocess.run(["/usr/pkg/bin/gpatch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", patch],
                   cwd=source, check=True)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": str(work)}
    make = ["/usr/bin/make", "MAKECONF=/dev/null", f"NETBSDSRCDIR={work}/usr/src",
            "USETOOLS=no", "HAMMER2_WRITE=yes", "MKMAN=no"]
    flags = subprocess.check_output([*make, "-v", "CFLAGS"], cwd=module, env=env, text=True)
    if "-DHAMMER2_WRITE" not in flags.split():
        raise ValueError("HAMMER2 module lacks write support")
    subprocess.run([*make, "-s", "-j2", "all"], cwd=source / "src", env=env, check=True)
    return source


def package(work, source):
    stage = work / "stage"
    files = []

    def add(name, data, mode=0o444):
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
        files.append(name)

    add(MODULE, (source / "src/sys/fs/hammer2/hammer2.kmod").read_bytes())
    for tool in TOOLS:
        binary = source / "src/sbin" / tool / tool
        add(f"sbin/{tool}", binary.read_bytes(), 0o555)
        add(f"man/man8/{tool}.8", binary.with_suffix(".8").read_bytes())
    notices = {(source / "COPYRIGHT").read_bytes(): None}
    for path in sorted((source / "src").rglob("*.[ch]")) + [work / "usr/src/sbin/mount/pathadj.c"]:
        for block in re.findall(rb"/\*.*?\*/", path.read_bytes(), re.S):
            if b"copyright (c)" in block.lower():
                notices[block] = None
    add("share/doc/netbsd-hammer2/COPYRIGHT", b"\n\n".join(notices) + b"\n")
    sources = "share/doc/netbsd-hammer2/source"
    add(f"{sources}/hammer2.tgz", (work / "hammer2.tgz").read_bytes())
    add(f"{sources}/{PATCH.name}", (work / PATCH.name).read_bytes())
    add(f"{sources}/pathadj.c", (work / "usr/src/sbin/mount/pathadj.c").read_bytes())
    inputs = {"release": RELEASE, "architecture": ARCH, "kernel_revision": NETBSD["kernel_revision"],
              "source_sets_sha512": NETBSD["source_sets_sha512"], "hammer2": HAMMER2}
    add(f"{sources}/inputs.json", (json.dumps(inputs, indent=2) + "\n").encode())
    plist = work / "PLIST"
    plist.write_text("@owner root\n@group wheel\n" + "\n".join(files) + "\n")
    version = subprocess.check_output(["/usr/sbin/pkg_create", "-V"], text=True).strip()
    architecture = subprocess.check_output(["/usr/bin/uname", "-p"], text=True).strip()
    info = work / "BUILD_INFO"
    info.write_text(f"OPSYS=NetBSD\nOS_VERSION={RELEASE}\nMACHINE_ARCH={architecture}\nPKGTOOLS_VERSION={version}\n"
                    "PKGPATH=filesystems/netbsd-hammer2\nCATEGORIES=filesystems\nLICENSE=modified-bsd AND 2-clause-bsd\n"
                    f"KERNEL=GENERIC\nHAMMER2_WRITE=yes\nHAMMER2_REVISION={REVISION}\n")
    info.chmod(0o644)
    artifact = work / f"{PACKAGE}.tgz"
    subprocess.run(["/usr/sbin/pkg_create", "-c", f"-HAMMER2 file system for NetBSD {RELEASE} {ARCH}",
                    "-d", f"-HAMMER2 tools and writable GENERIC module. Load with /sbin/modload /usr/pkg/{MODULE}",
                    "-B", info, "-f", plist, "-p", stage, "-I", "/usr/pkg",
                    "-u", "root", "-g", "wheel", artifact], check=True)
    with tarfile.open(artifact, "r:gz") as archive:
        for name in files:
            entry = archive.getmember(name)
            original = stage / name
            if (not entry.isfile() or entry.size != original.stat().st_size
                    or archive.extractfile(entry).read() != original.read_bytes()):
                raise ValueError("HAMMER2 package differs from staging: " + name)
    return artifact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, help="Offline directory with syssrc.tgz, src.tgz and hammer2.tgz")
    args = parser.parse_args()
    check_host()
    os.umask(0o077)
    output = args.output_dir.resolve() / f"{PACKAGE}.tgz"
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() or output.is_symlink():
        parser.error(f"Output already exists at {output}")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".hammer2-") as temporary:
        work = Path(temporary)
        source = compile_sources(work, args.source_dir)
        os.link(package(work, source), output)
    print(output)


if __name__ == "__main__":
    main()
