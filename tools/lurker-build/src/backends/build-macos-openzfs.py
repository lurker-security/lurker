#!/usr/bin/env python3
"""Build a separately signed macOS OpenZFS create utility. Never install or load a driver."""

import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-build/src"))
from lurker_build.common.dependencies import inputs
from lurker_build.common.downloads import fetch_pinned
from lurker_build.common.macos_openzfs import CAPABILITY, IDENTIFIER, PREFIX, check_linkage, signature_requirement
from lurker_build.common.records import atomic_json, sha256_file

RELEASE = inputs("macos-openzfs", ROOT)
NATIVE = ROOT / "lurker/native/macos/openzfs"


def run(directory, *args, **kwargs):
    subprocess.run(args, cwd=directory, check=True, **kwargs)


def prepare(work, cache, sources):
    sources.mkdir(parents=True)
    roots = {}
    for name, record in [("openzfs", RELEASE), ("gettext", RELEASE["gettext"]), ("openssl", RELEASE["openssl"])]:
        archive = sources / (name + ".tar.gz")
        shutil.copyfile(fetch_pinned(record, cache), archive)
        with tarfile.open(archive) as bundle:
            directory = work / name
            bundle.extractall(directory, filter="data")
            roots[name], = directory.iterdir()
    source = roots["openzfs"]
    for name, expected in RELEASE["patches"].items():
        artifact = sources / name
        shutil.copyfile(NATIVE / name, artifact)
        if sha256_file(artifact) != expected:
            raise ValueError(f"unexpected macOS OpenZFS patch: {name}")
        if name.endswith(".patch"):
            run(source, "git", "apply", "--unidiff-zero", artifact)
        else:
            dest = "lib/os/macos/libdiskmgt" if name == "lurker_diskutil.h" else "cmd/zpool"
            shutil.copyfile(artifact, source / dest / name)
    (source / ".nogitrelease").touch()
    for notice in ("LICENSE", "NOTICE", "COPYRIGHT"):
        shutil.copyfile(source / notice, sources / notice)
    shutil.copyfile(roots["openssl"] / "LICENSE.txt", sources / "openssl-LICENSE.txt")
    shutil.copyfile(roots["gettext"] / "gettext-runtime/intl/COPYING.LIB", sources / "gettext-COPYING.LIB")
    shutil.copyfile(__file__, sources / Path(__file__).name)
    atomic_json(sources / "macos-openzfs.json", RELEASE)
    return roots


def compile_creator(work, roots):
    prefix = work / "static"
    openssl = roots["openssl"]
    run(openssl, "./Configure", "darwin64-arm64-cc", "no-shared", "no-module", "no-tests",
        f"--prefix={prefix}", "--libdir=lib")
    run(openssl, "make", "-j2", "install_dev")
    intl = roots["gettext"] / "gettext-runtime"
    run(intl, "./configure", f"--prefix={prefix}", "--disable-shared", "--enable-static",
        "--with-included-libintl", "--disable-java", "--disable-csharp")
    run(intl, "make", "-j2", "-C", "intl", "install")
    for name in ("libssl.a", "libcrypto.a", "libintl.a"):
        if not (prefix / "lib" / name).is_file():
            raise ValueError("missing static archive " + name)
    source = roots["openzfs"]
    run(source, "./autogen.sh")
    env = os.environ | {"PKG_CONFIG_LIBDIR": str(prefix / "lib/pkgconfig"), "PKG_CONFIG_PATH": ""}
    run(source, "./configure", "--with-config=user", "--disable-shared", "--enable-static",
        "--prefix=/usr/local/zfs", "--sysconfdir=/etc", "--localstatedir=/var", "SED=gsed",
        f"CPPFLAGS=-I{prefix}/include", f"LDFLAGS=-L{prefix}/lib", f"--with-libintl-prefix={prefix}", env=env)
    run(source, "make", "-j2", "zpool", env=env)
    return source / "zpool"


def build(args, work):
    requirement = signature_requirement(args.team)
    destination = work / "payload"
    roots = prepare(work, args.cache, destination / "sources")
    program = destination / "zpool-create"
    shutil.copyfile(compile_creator(work, roots), program)
    program.chmod(0o755)
    check_linkage(program)
    run(work, "/usr/bin/codesign", "--force", "--timestamp", "--options", "runtime", "--identifier",
        IDENTIFIER, "--sign", os.environ["CODESIGN_IDENTITY"], program)
    run(work, "/usr/bin/codesign", "--verify", "--strict", requirement, program)
    check_linkage(program)
    if subprocess.check_output([program, "--check"], timeout=15) != CAPABILITY:
        raise ValueError("signed creator and loaded OpenZFS driver do not match")
    atomic_json(destination / "release.json", {"team": args.team, "sha256": sha256_file(program),
                                               "source": RELEASE["sha256"]})
    for path in [destination, *destination.rglob("*")]:
        path.chmod(0o755 if path == program or path.is_dir() else 0o644)
    package = work / "Lurker-OpenZFS.pkg"
    run(work, "/usr/bin/pkgbuild", "--root", destination, "--install-location", PREFIX, "--ownership",
        "recommended", "--identifier", IDENTIFIER, "--version", "2.4.1.3.2", "--sign",
        os.environ["INSTALLER_SIGN_IDENTITY"], package)
    run(work, "/usr/sbin/pkgutil", "--check-signature", package)
    with args.output.open("xb") as output, package.open("rb") as archive:
        shutil.copyfileobj(archive, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--team", required=True)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin" or platform.machine() != "arm64" or os.geteuid() == 0:
        parser.error("run on the arm64 Mac as the build user")
    with tempfile.TemporaryDirectory(prefix="lurker-openzfs-") as scratch:
        build(args, Path(scratch).resolve())


if __name__ == "__main__":
    main()
