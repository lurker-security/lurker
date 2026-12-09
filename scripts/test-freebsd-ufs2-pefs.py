#!/usr/bin/env python3
"""Run both installed PEFS credential cases on one private FreeBSD UFS2 disk."""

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pdf", type=Path, required=True)
    args = parser.parse_args()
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
        native("/sbin/mount", "-t", "ufs", device, target)
        os.chown(target, login.pw_uid, login.pw_gid)
        target.chmod(0o700)
        for credential in ("password", "keyfile"):
            output = native("/usr/local/bin/sudo", "-n", "-u", login.pw_name, "--", sys.executable, script,
                            "--binary", binary, "--commit", args.commit, "--backend", "pefs", "--filesystem", "ufs2",
                            "--root", target, "--credential", credential, "--pdf", pdf, "--sudo-cli",
                            timeout=1200, evidence=case / f"{credential}.log")
            observed = json.loads(output)
            receipt["credentials"][credential] = observed
            if observed["status"] != "passed" or observed["mount_remaining"]:
                raise RuntimeError(f"PEFS {credential} case did not close cleanly")
            evidence = Path(observed["receipt"])
            if not evidence.is_relative_to(target) or evidence.is_symlink():
                raise RuntimeError("PEFS evidence is outside the assigned backing")
            record = json.loads(evidence.read_text())
            with (case / f"{credential}.json").open("x") as stream:
                json.dump(record, stream, indent=2)
            if record["pefs_metadata_preserved_after_close"] != ["write", "append", "verify"]:
                raise RuntimeError("PEFS metadata evidence is incomplete")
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
                    rows = [entry.split() for entry in native("/sbin/mount", "-p").splitlines()]
                    expected = [f"/dev/{unit}", str(target), "ufs"]
                    if sum(row[:3] == expected for row in rows) != 1:
                        raise RuntimeError("The original UFS2 mount changed")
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
