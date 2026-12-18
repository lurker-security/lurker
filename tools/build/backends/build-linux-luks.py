#!/usr/bin/env python3
"""Build the unprivileged Linux file provider from one signed cryptsetup tree.

The adapter needs private crypt_storage_* symbols absent from the public
2.8.9 map. Revisit the public API and re-review every hunk on each update.
No install step, shared cryptsetup ABI, daemon, or kernel crypto fallback.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen

NATIVE = Path(__file__).resolve().parents[3] / "lurker/native/linux/luks"
VERSION = "2.8.9"
PROJECT = f"cryptsetup-{VERSION}"
BASE = "https://www.kernel.org/pub/linux/utils/cryptsetup/v2.8/"
ARCHIVE = PROJECT + ".tar.xz"
SIGNATURE = PROJECT + ".tar.sign"
SIGNER = "2A2918243FDE46648D0686F9D9B0577BD93E98FC"  # Milan Broz
PUBLIC_KEY = Path(__file__).resolve().with_name("cryptsetup-release.gpg")
PUBLIC_KEY_HASH = "67d937efc9176f8c61e199837a978d810574d1b00ea7e43a76b255982b0bbace"
SOURCES = {
    ARCHIVE: (BASE + ARCHIVE, "8667085a4f59174928948b501b4a2a68f7f1cce1cfe46170b8f40fa6534742b3"),
    SIGNATURE: (BASE + SIGNATURE, "b7ae95e574c289dec1cbd57ccbf8480f79589924bf2bbbd9962d0bd92bba90fe"),
}
# Keep upstream's metadata locks, refuse ambiguous copies and repair,
# forbid both mapping fallbacks, and require protected secret allocations.
# Upstream 2.8.9 still selects gcrypt Argon2 by header detection even with
# --disable-gcrypt-argon2. The patch honors external libargon2 consistently.
# Use the provider's 256 KiB secure pool for the upstream vector binary too.
# The default 16 KiB pool can exhaust on secure Twofish XTS contexts.
PATCH_HASH = "53c035aeeb3b1f6eec3cb906e641f075987f4fe4116b33da7fc3a970cf91b86f"
OPTIONS = [
    "--enable-option-checking=fatal", "--with-crypto_backend=gcrypt",
    "--disable-kernel_crypto", "--enable-libargon2", "--disable-gcrypt-argon2",
    "--disable-keyring", "--disable-external-tokens", "--disable-ssh-token",
    "--disable-luks2-reencryption", "--disable-udev", "--disable-hw-opal",
    "--disable-blkid", "--disable-nls", "--disable-asciidoc", "--disable-cryptsetup",
    "--disable-veritysetup", "--disable-integritysetup", "--enable-static", "--disable-shared",
]
CFLAGS = ["-O2", "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", "-fPIE",
          "-ffunction-sections", "-fdata-sections"]
LDFLAGS = ["-pie", "-Wl,--gc-sections,-z,relro,-z,now,-z,noexecstack"]
LIBRARIES = ["libgcrypt", "libargon2", "json-c", "uuid", "devmapper", "fuse3"]
PROTOCOL = "lurker-luks-2"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verified(data, expected, name):
    if sha(data) != expected:
        raise RuntimeError(f"SHA-256 mismatch for {name}")
    return data


def publish(target, data, mode=0o644):
    target.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(data)
        os.fchmod(tmp.fileno(), mode)
    Path(tmp.name).replace(target)


def fetch(cache, name, offline):
    url, digest = SOURCES[name]
    item = cache / name
    if item.is_symlink():
        raise RuntimeError(f"Symlink in private source cache: {name}")
    if item.exists():
        return verified(item.read_bytes(), digest, name)
    if offline:
        raise RuntimeError(f"Missing offline input: {name}")
    with urlopen(url, timeout=90) as response:
        data = verified(response.read(16 * 1024 * 1024), digest, name)
    publish(item, data, 0o600)
    return data


def signed_source(cache, work, offline, run):
    archive = fetch(cache, ARCHIVE, offline)
    signature = work / SIGNATURE
    signature.write_bytes(fetch(cache, SIGNATURE, offline))
    keyring = work / "release.gpg"
    # Isolate gpgv from both the user's keyring and mutable keyserver exports.
    if PUBLIC_KEY.is_symlink() or not PUBLIC_KEY.is_file():
        raise RuntimeError("Expected regular cryptsetup release public key")
    keyring.write_bytes(verified(PUBLIC_KEY.read_bytes(), PUBLIC_KEY_HASH, PUBLIC_KEY.name))
    unpacked = work / (PROJECT + ".tar")
    unpacked.write_bytes(lzma.decompress(archive))
    result = run(["gpgv", "--homedir", work, "--keyring", keyring,
                  "--status-fd=1", signature, unpacked], stdout=subprocess.PIPE)
    signatures = re.findall(rb"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", result.stdout, re.M)
    if signatures != [SIGNER.encode()]:
        raise RuntimeError("Unexpected cryptsetup release signer")
    with tarfile.open(unpacked, "r:") as source:
        source.extractall(work, filter="data")
    tree = work / PROJECT
    patch = verified((NATIVE / "cryptsetup.patch").read_bytes(), PATCH_HASH, "cryptsetup.patch")
    run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=tree, input=patch)
    return tree


def check_vectors(output):
    required = ["[aes-xts,512bits]", "[serpent-xts,512bits]", "[twofish-xts,512bits]",
                "argon2id [OK]", "pbkdf2-sha512 [OK]"]
    missing = [label for label in required if label not in output]
    if missing:
        raise RuntimeError("Missing required cryptsetup known-answer test: " + ", ".join(missing))


def compile_provider(work, tree, run):
    def read(args):
        return run(args, cwd=tree, stdout=subprocess.PIPE, text=True).stdout

    run(["./configure", *OPTIONS, "CFLAGS=" + " ".join(CFLAGS)], cwd=tree)
    run(["make", "-j4", "libcryptsetup.la"], cwd=tree)
    run(["make", "-C", "tests", "vectors-test"], cwd=tree)
    check_vectors(read(["tests/vectors-test"]))
    flags = shlex.split(read(["pkg-config", "--cflags", "--libs", *LIBRARIES]))
    base = ["cc", *CFLAGS, *LDFLAGS, "-Wall", "-Wextra", "-Werror",
            "-I.", "-Ilib", "-I", NATIVE, "-pthread"]
    # libgcc_s is needed at pthread exit. Resolve it before Landlock.
    private = [".libs/libcryptsetup.a", *flags, "-Wl,--no-as-needed", "-lgcc_s"]
    for name in ("storage", "transport"):
        libs = private if name == "storage" else shlex.split(read(["pkg-config", "--cflags", "--libs", "fuse3"]))
        test = work / name
        run([*base, NATIVE / "tests" / (name + ".c"), *libs, "-o", test], cwd=tree)
        run([test])
    binary = work / "lurker-luks"
    run([*base, NATIVE / "main.c", NATIVE / "storage.c", *private, "-o", binary], cwd=tree)
    run(["strip", "--strip-unneeded", binary])
    dynamic = read(["readelf", "-Wd", binary])
    needed = sorted(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic))
    if ("RPATH" in dynamic or "RUNPATH" in dynamic or "BIND_NOW" not in dynamic or
            "PIE" not in dynamic or "GNU_RELRO" not in read(["readelf", "-Wl", binary]) or
            any("libcryptsetup" in lib or "/" in lib for lib in needed) or
            not all(any(lib.startswith(dep) for lib in needed)
                    for dep in ("libgcrypt.so.", "libargon2.so.", "libfuse3.so."))):
        raise RuntimeError("Invalid private provider dependencies or hardening")
    if read([binary, "--lurker-userspace-version"]) != PROTOCOL + "\n":
        raise RuntimeError("Unexpected LUKS provider protocol")
    return binary.read_bytes(), {
        "needed": needed,
        "compiler": read(["cc", "--version"]).splitlines()[0],
        "dependencies": {lib: read(["pkg-config", "--modversion", lib]).strip() for lib in LIBRARIES},
    }


def build(output, cache, offline):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    if cache.is_symlink() or cache.stat().st_uid != os.getuid() or cache.stat().st_mode & 0o022:
        raise RuntimeError("Insecure work directory")
    with tempfile.TemporaryDirectory(prefix="build-", dir=cache) as temp:
        work = Path(temp).resolve()
        env = dict(os.environ, LC_ALL="C", TMPDIR=str(work))

        def run(args, **kwargs):
            return subprocess.run(args, env=env, check=True, timeout=360, **kwargs)

        tree = signed_source(cache, work, offline, run)
        inputs = {name: sha((NATIVE / name).read_bytes()) for name in ("main.c", "storage.c", "storage.h")}
        binary, details = compile_provider(work, tree, run)
        if any(sha((NATIVE / name).read_bytes()) != value for name, value in inputs.items()):
            raise RuntimeError("Changed LUKS adapter during build")
        notices = {}
        for name, path in {
            "COPYING": tree / "COPYING", "AUTHORS": tree / "AUTHORS",
            "COPYING.LGPL": tree / "docs/licenses/COPYING.LGPL-2.1-or-later-WITH-cryptsetup-OpenSSL-exception",
        }.items():
            data = path.read_bytes()
            relative = f"licenses/cryptsetup/{name}"
            notices[relative] = sha(data)
            publish(output.parent / relative, data)
        manifest = {
            "schema": 1, "version": VERSION, "protocol": PROTOCOL,
            "license": "GPL-2.0-or-later AND LGPL-2.1-or-later",
            "license_files": notices, "inputs": inputs, "signer_fingerprint": SIGNER,
            "source": SOURCES[ARCHIVE][0], "source_archive_sha256": SOURCES[ARCHIVE][1],
            "signature": SOURCES[SIGNATURE][0], "signature_sha256": SOURCES[SIGNATURE][1],
            "signing_key_sha256": PUBLIC_KEY_HASH, "patch_sha256": PATCH_HASH,
            "binary_sha256": sha(binary), "target": "x86_64-linux",
            "configure": OPTIONS, "cflags": CFLAGS, "ldflags": LDFLAGS, **details,
        }
        publish(output.parent / "luks-source.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        publish(output, binary, 0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64" or not os.getuid() or os.getuid() != os.geteuid():
        parser.error("Build only on x86-64 Linux as a normal user.")
    build(args.output, args.work_dir, args.offline)


if __name__ == "__main__":
    main()
