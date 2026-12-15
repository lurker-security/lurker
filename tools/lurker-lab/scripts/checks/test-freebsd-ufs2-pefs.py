#!/usr/bin/env python3
"""Run installed PEFS credential cases on a private FreeBSD UFS2 disk."""

import argparse
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys
import tempfile


PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"
ENVIRONMENT = {"LC_ALL": "C", "HOME": "/root", "PATH": PATH}
UFS2_SIZE = 128 * 1024**2
DEVICE = re.compile(r"md(?:0|[1-9][0-9]{0,7})")


def native(*argv, timeout=60, evidence=None):
    result = subprocess.run(tuple(map(str, argv)), stdin=subprocess.DEVNULL, capture_output=True,
                            env=ENVIRONMENT, timeout=timeout)
    if evidence is not None:
        with evidence.open("xb") as stream:
            stream.write(result.stdout + result.stderr)
    if result.returncode != 0:
        raise RuntimeError(f"{argv[0]} exited {result.returncode}: {result.stderr.decode(errors='replace')}")
    return result.stdout.decode().strip()


def owned_vnode(unit, image):
    info = image.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_size != UFS2_SIZE or info.st_nlink != 1:
        raise RuntimeError("The original memory-disk image changed")
    listing = native("/sbin/geom", "md", "list", unit)
    lines = [line.strip() for line in listing.splitlines()]
    if (lines[:3] != [f"Geom name: {unit}", "Providers:", f"1. Name: {unit}"]
            or lines.count(f"ident: MD-DEV{info.st_dev}-INO{info.st_ino}") != 1
            or lines.count("type: vnode") != 1 or lines.count("access: read-write") != 1
            or lines.count(f"length: {UFS2_SIZE}") != 1):
        raise RuntimeError("The kernel memory disk does not own the original test image")


def verify_trusted(path):
    if any(item.lstat().st_uid != 0 or item.lstat().st_mode & 0o022 or item.is_symlink()
           for item in (path, *path.parents)):
        raise ValueError("Use administrator-owned paths with protected ancestors")


def verify_backing_mount(unit, target, filesystem="ufs"):
    rows = [line.split() for line in native("/sbin/mount", "-p").splitlines()]
    entries = [row for row in rows if len(row) == 6 and row[1] == str(target)]
    if (len(entries) != 1 or entries[0][:3] != [f"/dev/{unit}", str(target), filesystem]
            or "rw" not in entries[0][3].split(",")):
        raise RuntimeError("The original writable backing mount changed")


def read_filesystem_receipt(observed, target, login):
    evidence = Path(observed["receipt"])
    if (evidence.parent.parent != target or evidence.name != "result.json"
            or re.fullmatch(r"lurker-fs-cli-[A-Za-z0-9_]{8}", evidence.parent.name) is None):
        raise RuntimeError("The filesystem evidence is outside the assigned backing")
    # Read caller-owned evidence with the caller's credentials.
    read_receipt = ("import os,sys\n"
                    "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n"
                    "with os.fdopen(fd, 'rb') as log: sys.stdout.buffer.write(log.read(65537))\n")
    data = native("/usr/local/bin/sudo", "-n", "-u", login.pw_name, "--",
                  sys.executable, "-I", "-c", read_receipt, evidence)
    if len(data.encode()) > 65536:
        raise RuntimeError("The filesystem evidence exceeds its size bound")
    return json.loads(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pdf", type=Path, required=True)
    parser.add_argument("--credential", action="append", choices=("password", "keyfile"))
    args = parser.parse_args()
    credentials = args.credential or ("password", "keyfile")
    if len(set(credentials)) != len(credentials):
        parser.error("Select each credential only once")
    if platform.system() != "FreeBSD" or os.geteuid() != 0:
        parser.error("Use an administrator account on the assigned FreeBSD guest")
    login = pwd.getpwnam(args.login)
    if login.pw_uid == 0:
        parser.error("Use a non-root test login")
    script = Path(__file__).with_name("test-filesystem-cli.py").absolute()
    binary = Path("/usr/local/bin/lurker")
    root = args.root.absolute()
    for path in (script, binary, root):
        verify_trusted(path)
    if not root.is_dir() or not all(parent.stat().st_mode & stat.S_IXOTH for parent in (root, *root.parents)):
        parser.error("Provide an administrator-owned scratch directory traversable by the test login")

    case = Path(tempfile.mkdtemp(prefix="pefs-ufs2-", dir=root))
    case.chmod(0o711)
    image, target, pdf = (case / name for name in ("backing.img", "backing", "bitcoin.pdf"))
    target.mkdir(mode=0o700)
    with image.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(UFS2_SIZE)
    with args.pdf.open("rb") as source:
        content = source.read(4 * 1024**2 + 1)
    if len(content) > 4 * 1024**2 or not content.startswith(b"%PDF-"):
        raise ValueError("Provide the fixed PDF payload within its size bound")
    with pdf.open("xb") as stream:
        stream.write(content)
        os.fchmod(stream.fileno(), 0o444)
    receipt = {"case": "F04", "commit": args.commit, "credentials": {}, "status": "failed"}
    unit = None
    initial_units = native("/sbin/mdconfig", "-l").split()
    initial_mounts = native("/sbin/mount", "-p")
    try:
        kernel = native("/sbin/sysctl", "-n", "kern.osreldate")
        annotations = native("/usr/local/sbin/pkg", "query", "%At\t%Av", "pefs-kmod")
        if annotations.splitlines().count(f"FreeBSD_version\t{kernel}") != 1:
            raise RuntimeError("The PEFS module package does not match the running kernel")
        receipt["pefs_module_kernel"] = kernel
        unit = native("/sbin/mdconfig", "-a", "-t", "vnode", "-f", image)
        if not DEVICE.fullmatch(unit) or unit in initial_units:
            raise RuntimeError("The assigned scratch image did not receive a fresh memory disk")
        owned_vnode(unit, image)
        device = Path("/dev") / unit
        native("/sbin/newfs", "-O", "2", device)
        owned_vnode(unit, image)
        superblock = native("/sbin/dumpfs", "-s", device)
        if not re.match(r"^magic\s+19540119 \(UFS2\)", superblock):
            raise RuntimeError("The assigned backing does not have a native UFS2 superblock")
        receipt["backing_format"] = "ufs2"
        native("/sbin/mount", "-t", "ufs", device, target)
        verify_backing_mount(unit, target)
        os.chown(target, login.pw_uid, login.pw_gid)
        target.chmod(0o700)
        for credential in credentials:
            verify_backing_mount(unit, target)
            output = native("/usr/local/bin/sudo", "-n", "-u", login.pw_name, "--", sys.executable, script,
                            "--binary", binary, "--commit", args.commit, "--backend", "pefs", "--filesystem", "ufs2",
                            "--root", target, "--credential", credential, "--pdf", pdf, "--sudo-cli",
                            timeout=None, evidence=case / f"{credential}.log")
            observed = json.loads(output)
            receipt["credentials"][credential] = observed
            if observed["status"] != "passed" or observed["mount_remaining"]:
                raise RuntimeError(f"PEFS {credential} case did not close cleanly")
            record = read_filesystem_receipt(observed, target, login)
            with (case / f"{credential}.json").open("x") as stream:
                json.dump(record, stream, indent=2)
            if record["pefs_metadata_preserved_after_close"] != ["write", "append", "verify"]:
                raise RuntimeError("PEFS metadata evidence is incomplete")
            verify_backing_mount(unit, target)
        receipt["status"] = "passed"
    except Exception as error:
        receipt["error"] = str(error)
    finally:
        try:
            if unit is not None:
                if not DEVICE.fullmatch(unit) or unit in initial_units:
                    raise RuntimeError("Memory disk ownership is uncertain")
                owned_vnode(unit, image)
                if os.path.ismount(target):
                    verify_backing_mount(unit, target)
                    native("/sbin/umount", target)
                owned_vnode(unit, image)
                native("/sbin/mdconfig", "-d", "-u", unit[2:])
            if native("/sbin/mdconfig", "-l").split() != initial_units or native("/sbin/mount", "-p") != initial_mounts:
                raise RuntimeError("The native inventory differs from its initial state")
            receipt["resources_restored"] = True
        except Exception as error:
            receipt["resources_restored"] = False
            receipt["cleanup_error"] = str(error)
            receipt["status"] = "failed"
        evidence = case / "result.json"
        with evidence.open("x") as stream:
            json.dump(receipt, stream, indent=2)
    print(json.dumps({"status": receipt["status"], "receipt": str(evidence)}), flush=True)
    return 0 if receipt["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
