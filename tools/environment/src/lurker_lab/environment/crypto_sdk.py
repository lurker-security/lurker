"""Supply missing post-quantum file tools without replacing system packages."""

import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_steps import command


# GnuPG's complete source archive includes the native libraries under PLAY/src.
SOURCES = {
    "gpg": {
        "version": "2.5.25", "root": "gnupg-w32-2.5.25",
        "url": "https://gnupg.org/ftp/gcrypt/gnupg/gnupg-w32-2.5.25_20261209.tar.xz",
        "bytes": 15487984, "sha256": "8a72a6bd9597a6bb6445bda158f266ba32bc32dad5345be0de641d9938e511d9",
    },
    "openssl": {
        "version": "4.1.1", "root": "openssl-4.1.1",
        "url": "https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz",
        "bytes": 55863916, "sha256": "cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62",
    },
}

# Build the libraries privately and link them into GnuPG. Use native zlib,
# bzip2 and SQLite when available, never their Windows copies in the archive.
GPG_BUILD = r"""
set -eu
cd "$1"
libs="$PWD/native"
export PATH="$libs/bin:$PATH" PKG_CONFIG_PATH="$libs/lib/pkgconfig"
export CPPFLAGS="-I$libs/include" LDFLAGS="-L$libs/lib"
for lib in libgpg-error npth libgcrypt libassuan libksba ntbtls; do
    (cd "PLAY/src/$lib"
     ./configure --prefix="$libs" --disable-doc --disable-nls --disable-shared --enable-static
     "$2" -j"$3"
     "$2" install)
done
./configure --prefix="$4" --disable-doc --disable-nls --disable-ccid-driver --with-pinentry-pgm="$6"
"$2" -j"$3"
"$2" install-strip DESTDIR="$5"
"""

# Embed just this SDK's lib directory. The CMS checks remove LD_LIBRARY_PATH.
OPENSSL_BUILD = r"""
set -eu
cd "$1"
perl ./Configure shared no-tests no-docs --prefix="$4" --openssldir="$4/ssl" --libdir=lib "-Wl,-rpath,$4/lib"
# install_ssldirs copies generated scripts such as CA.pl without a make dependency.
"$2" -j"$3" build_inst_sw
"$2" install_runtime install_modules install_ssldirs DESTDIR="$5"
"""


def supported(name, path, environment):
    """Only select an SDK here. The normal file probes still require round trips."""
    if not path:
        return False
    options, marker = (["--no-options", "--dump-options"], b"--require-pqc-encryption") if name == "gpg" else (
        ["cms", "-help"], b"-recip_kdf")
    result = subprocess.run([path, *options], env=environment, capture_output=True, timeout=30)
    if result.returncode or marker not in (result.stdout + result.stderr).split():
        return False
    if name == "gpg":
        # Leap's 2.5.5 advertises Kyber but fails to generate the protected
        # second key. GnuPG 2.5.14 added agent support for Kyber protection.
        config = subprocess.run([path, "--no-options", "--with-colons", "--list-config", "version"],
                                env=environment, capture_output=True, timeout=30)
        version = re.search(rb"^cfg:version:(\d+)\.(\d+)\.(\d+)", config.stdout, re.MULTILINE)
        return config.returncode == 0 and bool(version) and tuple(map(int, version.groups())) >= (2, 5, 14)
    return True


def install(name, host, cache, journal, environment):
    source = SOURCES[name]
    prefix = Path(cache) / "sdks" / name / source["version"]
    archive = fetch_pinned(source, Path(cache) / "downloads")
    parent = private_directory(prefix.parent)
    with tempfile.TemporaryDirectory(prefix=".build-", dir=parent) as directory:
        work = Path(directory)
        with tarfile.open(archive) as files:
            files.extractall(work, filter="data")
        make = resolve_tool("make", host, environment)
        if not make:
            raise ValueError("Install GNU make before building file tools.")
        script = GPG_BUILD if name == "gpg" else OPENSSL_BUILD
        argv = ["/bin/sh", "-c", script, name, work / source["root"], make, str(host.build_jobs), prefix, work]
        if name == "gpg":
            pinentry = resolve_tool("pinentry", host, environment)
            if not pinentry:
                raise ValueError("Install a native pinentry for GnuPG.")
            argv.append(pinentry)
        step = command("sdk-" + name, argv, environment, journal, source=source)
        staged = work / prefix.relative_to("/")
        staged.chmod(0o700)
        binary = staged / "bin" / name
        atomic_json(staged / "sdk.json", {"source": source, "sha256": sha256_file(binary)})
        os.rename(staged, prefix)
        return step


def prepare(host, identity, profile, cache, journal, *, apply):
    paths, changes, records = {}, [], []
    environment = tool_environment(host, profile)
    for name, source in SOURCES.items():
        if name in host.tools:
            continue
        destination = Path(cache) / "sdks" / name / source["version"]
        path = destination / "bin" / name
        try:
            if not destination.exists() and not destination.is_symlink():
                if not apply or supported(name, resolve_tool(name, host, environment), environment):
                    continue
                changes.append(install(name, host, cache, journal, environment))
            private_directory(destination)
            stamp = read_json(destination / "sdk.json")
            if path.is_symlink() or stamp != {"source": source, "sha256": sha256_file(path)}:
                raise ValueError(f"managed {name} source or executable digest mismatch")
            paths[name] = str(path)
        except (OSError, ValueError, RuntimeError, tarfile.TarError, subprocess.SubprocessError) as error:
            records.append(capability("sdk." + name, {"version": source["version"]}, {"error": str(error)}, False,
                                      f"Check the private {name} build or select a compatible executable. {error}"))
    return paths, changes, records
