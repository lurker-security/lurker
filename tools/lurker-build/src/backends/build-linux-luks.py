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

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lurker-build/src"))
try:
    from lurker_build.common.dependencies import inputs
    from lurker_build.common.downloads import fetch_pinned
finally:
    sys.path.pop(0)

NATIVE = ROOT / "lurker/native/linux/luks"
PIN = inputs("linux-luks", ROOT)
PROJECT = "cryptsetup-" + PIN["version"]
PUBLIC_KEY = Path(__file__).resolve().with_name("cryptsetup-release.gpg")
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


def signed_source(cache, work, run):
    archive = fetch_pinned({"url": PIN["source"], "sha256": PIN["source_archive_sha256"]}, cache)
    signature = fetch_pinned({"url": PIN["signature"], "sha256": PIN["signature_sha256"]}, cache)
    keyring = work / "release.gpg"
    # Isolate gpgv from both the user's keyring and mutable keyserver exports.
    if PUBLIC_KEY.is_symlink() or not PUBLIC_KEY.is_file():
        raise RuntimeError("Expected regular cryptsetup release public key")
    keyring.write_bytes(verified(PUBLIC_KEY.read_bytes(), PIN["signing_key_sha256"], PUBLIC_KEY.name))
    unpacked = work / (PROJECT + ".tar")
    unpacked.write_bytes(lzma.decompress(archive.read_bytes()))
    result = run(["gpgv", "--homedir", work, "--keyring", keyring,
                  "--status-fd=1", signature, unpacked], stdout=subprocess.PIPE)
    signatures = re.findall(rb"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", result.stdout, re.M)
    if signatures != [PIN["signer_fingerprint"].encode()]:
        raise RuntimeError("Unexpected cryptsetup release signer")
    with tarfile.open(unpacked, "r:") as source:
        source.extractall(work, filter="data")
    tree = work / PROJECT
    patch = verified((NATIVE / "cryptsetup.patch").read_bytes(), PIN["patch_sha256"], "cryptsetup.patch")
    run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=tree, input=patch)
    return tree, archive, signature


def check_vectors(output):
    required = ["[aes-xts,512bits]", "[serpent-xts,512bits]", "[twofish-xts,512bits]",
                "argon2id [OK]", "pbkdf2-sha512 [OK]"]
    missing = [label for label in required if label not in output]
    if missing:
        raise RuntimeError("Missing required cryptsetup known-answer test: " + ", ".join(missing))


def compile_provider(work, tree, run, jobs):
    def read(args):
        return run(args, cwd=tree, stdout=subprocess.PIPE, text=True).stdout

    run(["./configure", *OPTIONS, "CFLAGS=" + " ".join(CFLAGS)], cwd=tree)
    run(["make", f"-j{jobs}", "libcryptsetup.la"], cwd=tree)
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
    # Match the login-user runtime when a desktop session passes inheritable capabilities.
    probe = [binary, "--lurker-userspace-version"]
    if re.search(r"^CapInh:\s*0*[1-9a-fA-F]", Path("/proc/thread-self/status").read_text(), re.M):
        probe = ["setpriv", "--inh-caps=-all", "--", *probe]
    if read(probe) != PIN["protocol"] + "\n":
        raise RuntimeError("Unexpected LUKS provider protocol")
    return binary.read_bytes(), {
        "needed": needed,
        "compiler": read(["cc", "--version"]).splitlines()[0],
        "dependencies": {lib: read(["pkg-config", "--modversion", lib]).strip() for lib in LIBRARIES},
    }


def build(output, cache, jobs):
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="luks-", dir=output.parent) as temp:
        work = Path(temp).resolve()
        env = dict(os.environ, LC_ALL="C", TMPDIR=str(work))

        def run(args, **kwargs):
            return subprocess.run(args, env=env, check=True, timeout=360, **kwargs)

        tree, archive, signature = signed_source(cache, work, run)
        sources = output.parent / "sources"
        for key, path in (("source", archive), ("signature", signature)):
            publish(sources / Path(PIN[key]).name, path.read_bytes())
        publish(sources / PUBLIC_KEY.name, PUBLIC_KEY.read_bytes())
        inputs = {}
        for name in ("main.c", "storage.c", "storage.h", "cryptsetup.patch", "README.md"):
            data = (NATIVE / name).read_bytes()
            inputs[name] = sha(data)
            publish(sources / name, data)
        binary, details = compile_provider(work, tree, run, jobs)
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
        if notices != PIN["license_files"]:
            raise RuntimeError("Unexpected cryptsetup license files")
        manifest = {
            **PIN, "inputs": inputs, "binary_sha256": sha(binary),
            "configure": OPTIONS, "cflags": CFLAGS, "ldflags": LDFLAGS, **details,
        }
        publish(output.parent / "luks-source.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        publish(output, binary, 0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64" or not os.getuid() or os.getuid() != os.geteuid():
        parser.error("Build only on x86-64 Linux as a normal user.")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    build(args.output, args.cache, args.jobs)


if __name__ == "__main__":
    main()
