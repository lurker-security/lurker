#!/usr/bin/env python3
"""Verify the configured FreeBSD shutdown service before an assigned test reboot."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys
import time


SERVICE = Path("/usr/local/etc/rc.d/lurker_shutdown")
PACKAGE_SCRIPT = Path("/usr/local/share/lurker/host-setup/freebsd/lurker_shutdown")
CLI = Path("/usr/local/bin/lurker")
FIXTURE = Path("/srv/build/lurker/protected/lab/freebsd-shutdown-fixture")
SESSIONS = Path("/var/run/lurker-run/0/bsd")
SHUTDOWN_ACCOUNT = "root"
BOOT = re.compile(r"\{ sec = ([1-9][0-9]*), usec = ([0-9]{1,6}) \} .+")


def administrator_path(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("The shutdown check requires a canonical administrator path")
    for entry in (path, *path.parents):
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError("The shutdown path can be changed outside the administrator account")


def administrator_file(path):
    administrator_path(path)
    if not path.is_file():
        raise ValueError("The shutdown check requires a regular file")
    with path.open("rb") as stream:
        content = stream.read(65537)
    if not 0 < len(content) <= 65536:
        raise ValueError("The shutdown file is outside its size bound")
    return content


def native(argv, *, diagnostics=False, timeout=30):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False,
                            env={"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
                                 "LC_ALL": "C", "TZ": "UTC"})
    if result.returncode != 0 or (result.stderr and not diagnostics) or len(result.stdout) > 1024**2:
        raise ValueError("A native shutdown configuration query failed for " + argv[0])
    return result.stdout.decode("utf-8", errors="strict")


def checked_target(account, mountpoint):
    if (not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*", account)
            or not mountpoint.is_absolute() or mountpoint == Path("/") or ".." in mountpoint.parts
            or any(ord(char) < 32 for char in str(mountpoint))):
        raise ValueError("The shutdown test requires one account and an absolute private mountpoint")
    return account + "\t" + str(mountpoint)


def configured_cohort(account, mountpoint, query=native):
    checked_target(account, mountpoint)
    target = checked_target(SHUTDOWN_ACCOUNT, mountpoint)
    installed = administrator_file(SERVICE)
    if installed != administrator_file(PACKAGE_SCRIPT) or not SERVICE.stat().st_mode & 0o111:
        raise ValueError("The enabled shutdown service differs from the installed package copy")
    enabled = query(["/usr/sbin/service", "-e"]).splitlines()
    if enabled.count(str(SERVICE)) != 1:
        raise ValueError("The installed Lurker shutdown service is not enabled exactly once")
    local_dirs = query(["/usr/sbin/sysrc", "-n", "local_startup"]).split()
    if any(not Path(directory).is_absolute() or ".." in Path(directory).parts for directory in local_dirs):
        raise ValueError("The native shutdown script search path is invalid")
    scripts = sorted({str(path) for directory in ("/etc/rc.d", *local_dirs) for path in Path(directory).glob("*") if path.is_file()})
    order = query(["/sbin/rcorder", "-k", "shutdown", *scripts], diagnostics=True).splitlines()
    if order.count(str(SERVICE)) != 1:
        raise ValueError("The enabled service is missing from the native shutdown order")
    plan = query(["/usr/sbin/service", "lurker_shutdown", "oneplan"]).splitlines()
    if plan != [target]:
        raise ValueError("The configured shutdown cohort differs from the assigned test mountpoint")
    watchdog = query(["/usr/sbin/sysrc", "-n", "rcshutdown_timeout"]).strip()
    if re.fullmatch(r"[1-9][0-9]{0,8}", watchdog) is None:
        raise ValueError("The native shutdown watchdog requires a positive timeout in seconds")
    service_digest = hashlib.sha256(installed).hexdigest()
    boot = query(["/sbin/sysctl", "-n", "kern.boottime"]).strip()
    if BOOT.fullmatch(boot) is None:
        raise ValueError("The current FreeBSD boot identity is unavailable")
    cohort = json.dumps({"service_sha256": service_digest, "plan": plan}, sort_keys=True).encode()
    return {"status": "configured", "boot": boot, "service_sha256": service_digest,
            "cohort_sha256": hashlib.sha256(cohort).hexdigest(), "account": account, "mountpoint": str(mountpoint),
            "shutdown_account": SHUTDOWN_ACCOUNT, "watchdog_seconds": int(watchdog),
            "shutdown_order_index": order[::-1].index(str(SERVICE))}


def measured_budget(config, rehearsal, backing, *, filesystem="fusefs"):
    if not isinstance(rehearsal, dict):
        raise ValueError("The original close timing must be a JSON object")
    elapsed = rehearsal.get("elapsed_ms")
    if (rehearsal.get("status") != "completed" or type(rehearsal.get("exit")) is not int or rehearsal["exit"] != 0
            or rehearsal.get("cohort_sha256") != config["cohort_sha256"] or rehearsal.get("boot") != config["boot"]
            or rehearsal.get("backing") != backing or rehearsal.get("mount_filesystem", "fusefs") != filesystem
            or type(elapsed) is not int or elapsed < 0):
        raise ValueError("The measured close must match this shutdown cohort, boot, and backing file")
    remaining = min(120, config["watchdog_seconds"]) * 1000 - elapsed
    if remaining <= 0:
        raise ValueError(f"The cohort close took {elapsed} ms with a {config['watchdog_seconds']} s shutdown watchdog")
    return config | {"status": "ready", "measured_close_ms": elapsed, "watchdog_remaining_ms": remaining}


def mount_rows(text, target):
    rows = [line.split() for line in text.splitlines()]
    if any(len(row) != 6 for row in rows) or not any(row[1] == "/" for row in rows):
        raise ValueError("The FreeBSD mount table is incomplete or malformed")

    def decode(path):
        if re.search(r"\\(?![0-7]{3})", path):
            raise ValueError("The FreeBSD mount path has an unknown escape")
        return re.sub(r"\\([0-7]{3})", lambda found: chr(int(found[1], 8)), path)

    return [row for row in rows if decode(row[1]) == str(target)]


def fixture_path(path):
    if not path.is_relative_to(FIXTURE) or path == FIXTURE or path.resolve(strict=True) != path:
        raise ValueError("The close rehearsal requires paths inside the assigned shutdown fixture")
    administrator_path(path.parent)


def backing_file(account, source, mountpoint):
    fixture_path(mountpoint)
    fixture_path(source)
    if source.is_relative_to(mountpoint):
        raise ValueError("The encrypted source must be outside the test mount")
    info = source.lstat()
    if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != pwd.getpwnam(account).pw_uid
            or info.st_nlink != 1 or info.st_size != 512 * 1024**2):
        raise ValueError("The rehearsal requires the original private 512 MiB source file")
    return {"path": str(source), "device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size}


def mounted_fixture(account, source, mountpoint, query=native, *, filesystem="fusefs"):
    if filesystem not in {"fusefs", "ufs"}:
        raise ValueError("The shutdown fixture requires its assigned native filesystem")
    backing = backing_file(account, source, mountpoint)
    mounts = mount_rows(query(["/sbin/mount", "-p"]), mountpoint)
    if (len(mounts) != 1 or re.fullmatch(r"/dev/md(?:0|[1-9][0-9]*)\.eli", mounts[0][0]) is None
            or mounts[0][2] != filesystem or set(mounts[0][3].split(",")) & {"ro", "rw"} != {"rw"}):
        raise ValueError("The rehearsal requires the original writable GELI test mount")
    provider = Path(mounts[0][0])
    unit = provider.stem
    geom = [line.strip() for line in query(["/sbin/geom", "md", "list", unit]).splitlines() if line.strip()]
    expected = ("type: vnode", "access: read-write", f"length: {backing['bytes']}",
                f"ident: MD-DEV{backing['device']}-INO{backing['inode']}")
    if (geom[:3] != [f"Geom name: {unit}", "Providers:", f"1. Name: {unit}"]
            or not all(geom.count(line) == 1 for line in expected) or backing_file(account, source, mountpoint) != backing):
        raise ValueError("The FreeBSD memory disk differs from the assigned backing file")
    return provider, backing


def closed_fixture(account, source, mountpoint, query=native):
    backing = backing_file(account, source, mountpoint)
    if (mount_rows(query(["/sbin/mount", "-p"]), mountpoint) or not mountpoint.is_dir()
            or any(mountpoint.iterdir())):
        raise ValueError("The original mountpoint is not an empty unmounted directory")
    md = query(["/sbin/geom", "md", "list"])
    identity = f"ident: MD-DEV{backing['device']}-INO{backing['inode']}"
    if any(line.strip() == identity for line in md.splitlines()):
        raise ValueError("The original FreeBSD memory disk is still attached to this image")
    if os.path.lexists(SESSIONS):
        administrator_path(SESSIONS)
        for path in SESSIONS.glob("*.json"):
            session = json.loads(administrator_file(path))
            if any(session.get(key) == str(source) for key in ("source", "create_target")):
                raise ValueError("A Lurker session still refers to the original image")
    if backing_file(account, source, mountpoint) != backing:
        raise ValueError("The original image changed during the closed fixture observation")
    return backing


def measure_cohort(account, source, mountpoint, query=native, *, filesystem="fusefs"):
    provider, backing = mounted_fixture(account, source, mountpoint, query, filesystem=filesystem)
    config = configured_cohort(account, mountpoint, query)
    start = time.monotonic_ns()
    query(["/usr/sbin/service", "lurker_shutdown", "onestop"], timeout=min(120, config["watchdog_seconds"]))
    elapsed = (time.monotonic_ns() - start + 999999) // 1000000
    if (mount_rows(query(["/sbin/mount", "-p"]), mountpoint)
            or os.path.lexists(provider) or os.path.lexists(provider.with_suffix(""))):
        raise ValueError("The rehearsal left the original mount or a GELI provider active")
    if closed_fixture(account, source, mountpoint, query) != backing:
        raise ValueError("The original backing file changed during the measured close")
    if configured_cohort(account, mountpoint, query) != config:
        raise ValueError("The configured shutdown cohort changed during the measured close")
    record = {"status": "completed", "exit": 0, "boot": config["boot"], "cohort_sha256": config["cohort_sha256"],
              "elapsed_ms": elapsed, "closed_provider": str(provider), "backing": backing}
    if filesystem != "fusefs":
        record["mount_filesystem"] = filesystem
    return measured_budget(config, record, backing, filesystem=filesystem) | {"rehearsal": record}


def guest_identity(query=native):
    uuid = query(["/sbin/sysctl", "-n", "kern.hostuuid"]).strip()
    release = query(["/usr/bin/uname", "-r"]).strip()
    if (re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid) is None
            or uuid == "00000000-0000-0000-0000-000000000000" or re.fullmatch(r"[0-9][A-Za-z0-9_.+-]*", release) is None):
        raise ValueError("The guest requires a stable FreeBSD identity and kernel release")
    administrator_path(CLI)
    if not CLI.is_file() or not CLI.stat().st_mode & 0o111:
        raise ValueError("The original installed Lurker CLI is unavailable")
    with CLI.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"machine": uuid, "release": release, "cli_sha256": digest}


def reopened_guest(config, receipt, backing, guest):
    if not isinstance(receipt, dict) or receipt.get("status") != "ready" or receipt.get("guest") != guest:
        raise ValueError("The reboot requires the original authorized guest and installed CLI")
    earlier = BOOT.fullmatch(receipt.get("boot", "")) if isinstance(receipt.get("boot"), str) else None
    now = BOOT.fullmatch(config["boot"])
    if earlier is None or now is None or tuple(map(int, now.groups())) <= tuple(map(int, earlier.groups())):
        raise ValueError("The original guest has no new native boot identity")
    if any(receipt.get(field) != config[field] for field in ("cohort_sha256", "watchdog_seconds")):
        raise ValueError("The shutdown service or watchdog changed during reboot")
    original = receipt.get("backing")
    if not isinstance(original, dict) or any(original.get(field) != backing[field] for field in ("path", "inode", "bytes")):
        raise ValueError("The original GELI image changed during reboot")
    return config | {"status": "ready-to-reopen", "previous_boot": receipt["boot"], "guest": guest, "backing": backing}


def input_receipt(path):
    data = sys.stdin.buffer.read(65537) if path == Path("-") else administrator_file(path)
    if not 0 < len(data) <= 65536:
        raise ValueError("The shutdown receipt is outside its size bound")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("The shutdown receipt must be a JSON object")
    return result


def retire_fixture(source, current, receipt):
    if source.name != "vault.img" or receipt != current or current.get("status") != "closed":
        raise ValueError("Fixture retirement requires the exact closed shutdown image receipt")
    info = source.lstat()
    original = current["backing"]
    if (info.st_dev, info.st_ino, info.st_size, info.st_nlink) != (
            original["device"], original["inode"], original["bytes"], 1):
        raise ValueError("The closed image changed before retirement")
    source.unlink()
    descriptor = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return current | {"status": "retired"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True, help="Assigned login that owns the GELI test image")
    parser.add_argument("--mountpoint", required=True, type=Path)
    parser.add_argument("--source", type=Path, help="Original private GELI file for the measured close")
    parser.add_argument("--mount-filesystem", choices=("fusefs", "ufs"), default="fusefs")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rehearsal", type=Path, help="Administrator-owned timing receipt from the original cohort close")
    mode.add_argument("--measure", action="store_true", help="Close the assigned test fixture normally and measure the cohort")
    mode.add_argument("--observe-mount", action="store_true", help="Identify the assigned live GELI payload fixture")
    mode.add_argument("--closed", action="store_true", help="Verify normal release of the assigned GELI payload fixture")
    mode.add_argument("--after-reboot", type=Path, help="Administrator-owned original ready receipt from --rehearsal")
    mode.add_argument("--retire", type=Path, help="Exact closed disposable image receipt, or - for standard input")
    args = parser.parse_args()
    if bool(args.source) != (args.measure or args.observe_mount or args.closed
                            or args.rehearsal is not None or args.after_reboot is not None or args.retire is not None):
        parser.error("Use --source with a measured, mounted, closed, reboot, or retirement operation")
    try:
        if platform.system() != "FreeBSD" or os.geteuid() != 0:
            raise ValueError("The shutdown cohort check requires a FreeBSD administrator")
        result = (measure_cohort(args.account, args.source, args.mountpoint, filesystem=args.mount_filesystem) if args.measure
                  else configured_cohort(args.account, args.mountpoint))
        if args.mount_filesystem != "fusefs":
            result["mount_filesystem"] = args.mount_filesystem
        if args.observe_mount or args.rehearsal:
            provider, backing = mounted_fixture(args.account, args.source, args.mountpoint, filesystem=args.mount_filesystem)
            if args.rehearsal:
                receipt = input_receipt(args.rehearsal)
                result = measured_budget(result, receipt.get("rehearsal", receipt), backing, filesystem=args.mount_filesystem)
            else:
                result["status"] = "mounted"
            result |= {"mounted_provider": str(provider), "backing": backing, "guest": guest_identity()}
        if args.closed or args.after_reboot or args.retire:
            backing = closed_fixture(args.account, args.source, args.mountpoint)
            guest = guest_identity()
            if args.after_reboot:
                receipt = input_receipt(args.after_reboot)
                if receipt.get("mount_filesystem", "fusefs") != args.mount_filesystem:
                    raise ValueError("The original reboot receipt selected a different filesystem")
                result = reopened_guest(result, receipt, backing, guest)
            else:
                result |= {"status": "closed", "backing": backing, "guest": guest}
                if args.retire:
                    result = retire_fixture(args.source, result, input_receipt(args.retire))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    main()
