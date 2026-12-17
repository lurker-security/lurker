#!/usr/bin/env python3
"""Build an optional HAMMER2 tools and kernel module package on NetBSD 11.1 amd64."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


RELEASE = "11.1"
PACKAGE = "netbsd-hammer2-1.2.13"
REVISION = "64095c3947f246f3eb6a8d7341ba856e057b6a6c"
MODULE = f"lib/modules/amd64/{RELEASE}/hammer2.kmod"
TOOLS = ("hammer2", "newfs_hammer2", "mount_hammer2", "fsck_hammer2")
SETS = f"https://cdn.netbsd.org/pub/NetBSD/NetBSD-{RELEASE}/source/sets"
ARCHIVES = {
    "syssrc.tgz": (f"{SETS}/syssrc.tgz",
                   "11ae0c68cd662659d10abd6dd110cbc77bdc073ab03d878e931b3b7fe85ad088"
                   "2bd51ec677fc0410a386cd14e45997e94b029e0ec2429d539d4707e6de332454"),
    "src.tgz": (f"{SETS}/src.tgz",
                "229d7e090d02c23793d3936fdeb825f5f7b955c13e0de7dd3f7b3394801ea70c"
                "ce06dc8d8c6400a5a93e18d066fa10e18b3d77703e2d37dc0a4737ac61b45d47"),
    "hammer2.tgz": (f"https://codeload.github.com/kusumi/netbsd_hammer2/tar.gz/{REVISION}",
                    "7628c61b6015538688213ce6ced4cd92e148326d822e4eb2b3b49c1ae5a0e8ae"
                    "c9b580f7b5d9eeb84e8ac891604aaf148c8d156173eca954ee8020a70bf37ea7"),
}


def check_host():
    host = os.uname()
    if os.geteuid() == 0:
        raise ValueError("Build as an unprivileged user")
    if ((host.sysname, host.release, host.machine) != ("NetBSD", RELEASE, "amd64")
            or not host.version.startswith(f"NetBSD {RELEASE} (GENERIC) ")
            or subprocess.check_output(["/sbin/sysctl", "-n", "kern.osrevision"], text=True).strip() != "1101000000"):
        raise ValueError("Requires the NetBSD 11.1 GENERIC amd64 release kernel")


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
    archive.unlink()


def compile_sources(work, source_dir):
    extract(work, source_dir, "syssrc.tgz", "usr/src/common/include",
            *(f"usr/src/sys/arch/{arch}/include" for arch in ("amd64", "i386", "x86", "xen")),
            *(f"usr/src/sys/{subdir}" for subdir in "conf fs kern lib miscfs modules net netinet secmodel sys ufs uvm".split()))
    extract(work, source_dir, "src.tgz", "usr/src/sbin/mount")
    extract(work, source_dir, "hammer2.tgz")
    source = work / f"netbsd_hammer2-{REVISION}"
    module = source / "src/sys/fs/hammer2"
    # Upstream hardcodes /usr/src for this one include. Keep the release tree private.
    makefile = module / "Makefile"
    makefile.write_text(makefile.read_text().replace('"/usr/src/sys/modules/Makefile.inc"',
                                                    '"${NETBSDSRCDIR}/sys/modules/Makefile.inc"'))
    # cmd_recover.c uses the OpenSSL SHA256 interface in NetBSD 11's base libcrypto.
    utility = source / "src/sbin/hammer2/Makefile"
    utility.write_text(utility.read_text().replace("LDADD+=", "LDADD+= -lcrypto"))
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
    plist = work / "PLIST"
    plist.write_text("@owner root\n@group wheel\n" + "\n".join(files) + "\n")
    version = subprocess.check_output(["/usr/sbin/pkg_create", "-V"], text=True).strip()
    info = work / "BUILD_INFO"
    info.write_text(f"OPSYS=NetBSD\nOS_VERSION={RELEASE}\nMACHINE_ARCH=x86_64\nPKGTOOLS_VERSION={version}\n"
                    "PKGPATH=filesystems/netbsd-hammer2\nCATEGORIES=filesystems\nLICENSE=modified-bsd AND 2-clause-bsd\n"
                    f"KERNEL=GENERIC\nHAMMER2_WRITE=yes\nHAMMER2_REVISION={REVISION}\n")
    info.chmod(0o644)
    artifact = work / f"{PACKAGE}.tgz"
    subprocess.run(["/usr/sbin/pkg_create", "-c", "-HAMMER2 file system for NetBSD 11.1 amd64",
                    "-d", f"-HAMMER2 tools and writable GENERIC module. Load with /sbin/modload /usr/pkg/{MODULE}",
                    "-B", info, "-f", plist, "-p", stage, "-I", "/usr/pkg",
                    "-u", "root", "-g", "wheel", artifact], check=True)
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
