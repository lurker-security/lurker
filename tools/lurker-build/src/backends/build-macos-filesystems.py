#!/usr/bin/env python3
"""Build the macOS filesystem helpers and their corresponding source and notices."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-build/src"))
from lurker_build.common.dependencies import inputs
from lurker_build.common.downloads import extract_sdk, fetch_pinned
from lurker_build.common.macos_fuse import MACFUSE, require_build_library
from lurker_build.common.formats.macos_app import (
    FILESYSTEM_LICENSES, FILESYSTEM_MANIFEST, FILESYSTEM_SOURCES,
    tree_files, verify_filesystem_stage,
)
from lurker_build.common.records import atomic_json, read_json, sha256_file

RELEASE = inputs("macos-filesystems", ROOT)
SCRIPTS = ROOT / "tools/lurker-build/src/backends"


def run(directory, *command, env=None):
    print("+", *command, flush=True)
    subprocess.run(command, cwd=directory, env=env, check=True)


def tool(name):
    path = shutil.which(name)
    if not path:
        raise ValueError(f"Missing macOS build tool: {name}")
    return Path(path)


def build_tool(work, name, *args):
    output = work / name
    try:
        run(work, sys.executable, "-I", "-B", SCRIPTS / f"build-macos-{name}.py",
            "--output-dir", output, *args)
    except subprocess.CalledProcessError:
        # The temporary build tree is discarded on failure too.
        logs = list((output / "logs").glob("*.log"))
        if logs:
            print(max(logs, key=lambda path: path.stat().st_mtime_ns).read_bytes()[-4096:].decode(errors="replace"),
                  file=sys.stderr)
        raise
    return output


def lkl_source(source, destination):
    """Archive the verified commit, checking out only the Darwin profile's inputs."""
    release = RELEASE["lkl"]
    source.mkdir()
    run(source, "git", "init", "-q")
    run(source, "git", "fetch", "-q", "--no-tags", "--depth=1", release["repository"], release["commit"])
    run(source, "git", "update-ref", "HEAD", "FETCH_HEAD")
    identity = subprocess.check_output(["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=source, text=True)
    if identity.splitlines() != [release["commit"], release["tree"]]:
        raise ValueError("Darwin LKL checkout differs from the selected release")
    command = ["git", "-c", "tar.umask=0002", "-c", "core.autocrlf=false",
               "archive", "--format=tar", "--prefix=lkl/", "HEAD"]
    digest = hashlib.sha256()
    with subprocess.Popen(command, cwd=source, stdout=subprocess.PIPE) as archive, \
            gzip.open(destination, "wb", compresslevel=3) as output:
        while data := archive.stdout.read(1024**2):
            digest.update(data)
            output.write(data)
        if archive.wait() or digest.hexdigest() != release["tar_sha256"]:
            raise ValueError("Darwin LKL archive checksum mismatch")

    # Unused Netfilter sources contain case collisions on default Mac volumes.
    run(source, "git", "checkout", "-q", "HEAD", "--", "COPYING", "LICENSES", "tools/lkl")
    objects = read_json(source / "tools/lkl/darwin/profile/objects.json")
    directories = sorted({str(Path(item["source"]).parent) for item in objects})
    run(source, "git", "checkout", "-q", "HEAD", "--", "include", "arch/lkl", *directories,
        ":!net/netfilter", ":!include/uapi/linux/netfilter*/xt_*",
        ":!include/uapi/linux/netfilter*/ipt_*", ":!include/uapi/linux/netfilter*/ip6t_*")
    for name, expected in release["pre_patch_sha256"].items():
        if sha256_file(source / name) != expected:
            raise ValueError(f"Unexpected Darwin LKL input: {name}")


def guardian(work, sources, licenses, llvm, jobs):
    source, library = work / "lkl", work / "library"
    lkl_source(source, sources / "lkl.tar.gz")
    run(source, "git", "apply", sources / "lkl-darwin-flush.patch", sources / "lkl-darwin-symbols.patch")
    run(source, sys.executable, "-I", "-B", "tools/lkl/darwin/build.py", "--output", library,
        "--work", work / "objects", "--clang", llvm / "bin/clang", "--jobs", str(jobs))
    output = build_tool(work, "lkl-filesystem-driver", "--lkl-source", source,
                        "--library", library / "liblkl.a", "--library-sha256", sha256_file(library / "liblkl.a"),
                        "--include-dir", library / "include")
    shutil.copytree(output / "source/tools/lkl", sources / "guardian")
    shutil.copytree(source / "LICENSES", licenses / "lkl/LICENSES")
    shutil.copyfile(source / "COPYING", licenses / "lkl/COPYING")
    return output / "lklfuse-macfuse"


def autotools(work, sources, licenses, name, root, *args, env=None):
    directory = work / name
    extract_sdk(sources / (name + ".tar.gz"), directory, root=root)
    if name == "exfat":
        run(directory, "git", "apply", sources / "exfat-macfuse-exclusive.patch")
    run(directory, "autoreconf", "--force", "--install")
    run(directory, "./configure", "--prefix=" + str(work / "prefix"), *args,
        env=os.environ | {"CC": "/usr/bin/clang"} | (env or {}))
    (licenses / name).mkdir()
    for notice in directory.glob("COPYING*"):
        shutil.copyfile(notice, licenses / name / notice.name)
    return directory


def build(work, jobs):
    stage = work / "stage"
    helpers, sources, licenses = stage / "Helpers", stage / FILESYSTEM_SOURCES, stage / FILESYSTEM_LICENSES
    for directory in (helpers, sources, licenses):
        directory.mkdir(parents=True)
    for name, expected in RELEASE["patches"].items():
        patch = ROOT / "lurker/native/macos" / name
        if sha256_file(patch) != expected:
            raise ValueError(f"Unexpected macOS filesystem patch: {name}")
        shutil.copyfile(patch, sources / name)
    for name in ("exfat", "ntfs-3g", "ntfs2btrfs"):
        fetch_pinned(RELEASE[name], work / "downloads").rename(sources / (name + ".tar.gz"))

    llvm = tool("clang-scan-deps").resolve().parents[1]
    converter = build_tool(work, "ntfs2btrfs", "--source-archive", sources / "ntfs2btrfs.tar.gz",
                           "--llvm-root", llvm, "--cmake", tool("cmake"), "--ninja", tool("ninja"),
                           "--pkg-config", tool("pkg-config"))
    (licenses / "ntfs2btrfs").mkdir()
    shutil.copyfile(converter / "source/LICENCE", licenses / "ntfs2btrfs/LICENCE")

    ntfs = autotools(work, sources, licenses, "ntfs-3g", "ntfs-3g-" + RELEASE["ntfs-3g"]["version"],
                     "--disable-ntfs-3g", "--disable-shared", "--enable-static", "--disable-crypto",
                     "ac_cv_header_libintl_h=no")
    run(ntfs, "make", "-C", "libntfs-3g", "-j" + str(jobs))
    run(ntfs, "make", "-C", "ntfsprogs", "mkntfs", "-j" + str(jobs))

    # exFAT needs macFUSE 2 even when FUSE-T and macFUSE 3 are installed.
    require_build_library(MACFUSE)
    pc = work / "macfuse2-pc"
    pc.mkdir()
    shutil.copyfile("/usr/local/lib/pkgconfig/fuse.pc", pc / "fuse.pc")
    exfat = autotools(work, sources, licenses, "exfat", "exfat-" + RELEASE["exfat"]["commit"],
                      env={"PKG_CONFIG_PATH": str(pc), "PKG_CONFIG_LIBDIR": str(pc)})
    run(exfat, "make", "-j1")

    xfs = build_tool(work, "xfsprogs", "--cc", "/usr/bin/clang", "--cache-dir", sources)
    shutil.copytree(xfs / "licenses", licenses / "xfsprogs")
    binaries = {
        "mkfs.xfs": xfs / "mkfs.xfs",
        "mkntfs": ntfs / "ntfsprogs/mkntfs",
        "ntfs2btrfs": converter / "build/ntfs2btrfs",
        "fuse-exfat-macfuse": exfat / "fuse/mount.exfat-fuse",
        "lklfuse-macfuse": guardian(work, sources, licenses, llvm, jobs),
    }
    for name, binary in binaries.items():
        shutil.copyfile(binary, helpers / name)
        (helpers / name).chmod(0o755)
    for resource in (stage / "Resources").rglob("*"):
        if resource.is_file():
            resource.chmod(0o644)
    artifacts = {name: info["sha256"] for name, info in tree_files(stage).items()}
    atomic_json(stage / FILESYSTEM_MANIFEST, {"schema": 1, "architecture": platform.machine(),
                                              "inputs": RELEASE, "artifacts": artifacts})
    verify_filesystem_stage(ROOT, stage, platform.machine())
    return stage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        parser.error("Native Apple silicon required")
    if not os.getuid() or os.geteuid() != os.getuid() or os.getegid() != os.getgid():
        parser.error("Build as the login user")
    destination = args.output_dir.absolute()
    if args.jobs < 1 or destination.exists() or destination.is_symlink():
        parser.error("Use a positive job count and a new stage directory")
    os.umask(0o022)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".macos-filesystems-") as temp:
        # Standalone targets may be under the product Git checkout.
        os.environ["GIT_CEILING_DIRECTORIES"] = str(Path(temp).resolve())
        build(Path(temp), args.jobs).rename(destination)


if __name__ == "__main__":
    main()
