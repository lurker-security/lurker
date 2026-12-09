#!/usr/bin/env python3
"""Run one installed CryFS case on each of the native NTFS and exFAT backings."""

import argparse
import json
import os
import platform
import pwd
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

suite = Path(__file__).absolute().parent
support = runpy.run_path(str(suite / "test-freebsd-ufs2-pefs.py"))
native = support["native"]
geometry = support["owned_vnode"]
trusted = support["verify_trusted"]
device_pattern = support["DEVICE"]

FORMATS = {
    "ntfs": (("/usr/local/sbin/mkntfs", "-Q"), "/usr/local/bin/ntfs-3g"),
    "exfat": (("/usr/local/sbin/mkfs.exfat",), "/usr/local/sbin/mount.exfat"),
}


def inventory():
    return native("/sbin/mdconfig", "-l").split(), native("/sbin/mount", "-p")


def run_backing(case, backing, login, args):
    result = {"backing": backing, "status": "failed", "resources_restored": False}
    source, target = case / "backing.img", case / "mount"
    target.mkdir(mode=0o700)
    with source.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(support["UFS2_SIZE"])
    initial = inventory()
    unit = None
    try:
        unit = native("/sbin/mdconfig", "-a", "-t", "vnode", "-f", source)
        if not device_pattern.fullmatch(unit) or unit in initial[0]:
            raise RuntimeError("The native memory disk is not newly owned")
        geometry(unit, source)
        device = Path("/dev") / unit
        formatter, mounter = FORMATS[backing]
        native(*formatter, device, evidence=case / "formatter.log")
        result["native_type"] = native("/usr/sbin/fstyp", device)
        if result["native_type"] != backing:
            raise RuntimeError("The assigned formatter produced a different filesystem")
        options = f"uid={login.pw_uid},gid={login.pw_gid},dmask=0077,fmask=0177"
        native(
            mounter, "-o", options, device, target, evidence=case / "backing-mount.log"
        )
        if not os.path.ismount(target) or target.stat().st_uid != login.pw_uid:
            raise RuntimeError(
                "The native backing did not mount for the assigned login"
            )
        answer = native(
            "/usr/local/bin/sudo",
            "-n",
            "-u",
            login.pw_name,
            "--",
            sys.executable,
            suite / "test-filesystem-cli.py",
            "--binary",
            "/usr/local/bin/lurker",
            "--commit",
            args.commit,
            "--backend",
            "cryfs",
            "--filesystem",
            backing,
            "--root",
            target,
            "--credential",
            "password",
            "--pdf",
            args.pdf,
            timeout=1200,
            evidence=case / "cryfs.log",
        )
        observed = json.loads(answer)
        result["installed_cli"] = observed
        if observed["status"] != "passed" or observed["mount_remaining"]:
            raise RuntimeError("The installed CryFS lifecycle did not close")
        path = Path(observed["receipt"])
        if not path.is_relative_to(target) or path.is_symlink():
            raise RuntimeError(
                "The filesystem evidence is outside the assigned fixture"
            )
        (case / "cryfs.json").write_bytes(path.read_bytes())
        result["status"] = "passed"
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as error:
        result["error"] = str(error)
        output = case / "cryfs.log"
        if output.is_file():
            first = output.read_text().splitlines()
            if first:
                try:
                    report = json.loads(first[0])
                    path = Path(report["receipt"])
                    if path.is_relative_to(target) and not path.is_symlink():
                        (case / "cryfs.json").write_bytes(path.read_bytes())
                except (OSError, ValueError, KeyError):
                    pass
    finally:
        try:
            if unit:
                if not device_pattern.fullmatch(unit) or unit in initial[0]:
                    raise RuntimeError("Memory disk ownership requires reconciliation")
                geometry(unit, source)
                if os.path.ismount(target):
                    rows = [
                        row.split() for row in native("/sbin/mount", "-p").splitlines()
                    ]
                    if (
                        sum(
                            row[:3] == [f"/dev/{unit}", str(target), "fusefs"]
                            for row in rows
                        )
                        != 1
                    ):
                        raise RuntimeError(
                            "The original FUSE backing mount has a different identity"
                        )
                    native("/sbin/umount", target)
                geometry(unit, source)
                native("/sbin/mdconfig", "-d", "-u", unit[2:])
            result["resources_restored"] = inventory() == initial
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            result["cleanup_error"] = str(error)
        if not result["resources_restored"]:
            result["status"] = "failed"
        (case / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pdf", type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != "FreeBSD" or os.geteuid() != 0:
        parser.error("Run on the assigned FreeBSD guest as administrator")
    login = pwd.getpwnam(args.login)
    if login.pw_uid == 0:
        parser.error("Use an assigned non-root test login")
    root = args.root.absolute()
    manifest = Path("/usr/local/share/lurker/provenance/cryfs.json")
    for path in (suite, root, manifest, Path("/usr/local/bin/lurker")):
        trusted(path)
    config = json.loads(manifest.read_text())
    if config["target"]["os"] != "FreeBSD" or config["patches"]:
        raise RuntimeError(
            "The installed native CryFS package does not have an empty patch inventory"
        )
    case = Path(tempfile.mkdtemp(prefix="cryfs-backing-", dir=root))
    case.chmod(0o711)
    output = {
        "case": "F03",
        "product_commit": args.commit,
        "cryfs_revision": config["revision"],
        "patches": config["patches"],
        "runs": [],
    }
    for backing in FORMATS:
        extent = case / backing
        extent.mkdir(mode=0o711)
        record = run_backing(extent, backing, login, args)
        output["runs"].append(record)
        if not record["resources_restored"]:
            break
    output["status"] = (
        "passed"
        if len(output["runs"]) == 2
        and all(run["status"] == "passed" for run in output["runs"])
        else "failed"
    )
    receipt = case / "result.json"
    receipt.write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps({"status": output["status"], "receipt": str(receipt)}), flush=True)
    return int(output["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
