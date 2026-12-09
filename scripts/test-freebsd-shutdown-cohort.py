#!/usr/bin/env python3
"""Verify the configured FreeBSD shutdown service before an assigned test reboot."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import time


SERVICE = Path("/usr/local/etc/rc.d/lurker_shutdown")
PACKAGE_SCRIPT = Path("/usr/local/share/lurker/host-setup/freebsd/lurker_shutdown")
FIXTURE = Path("/var/db/lurker-lab/freebsd-shutdown-fixture")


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
    target = checked_target(account, mountpoint)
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
    if re.fullmatch(r"\{ sec = [1-9][0-9]*, usec = [0-9]+ \} .+", boot) is None:
        raise ValueError("The current FreeBSD boot identity is unavailable")
    cohort = json.dumps({"service_sha256": service_digest, "plan": plan}, sort_keys=True).encode()
    return {"status": "configured", "boot": boot, "service_sha256": service_digest,
            "cohort_sha256": hashlib.sha256(cohort).hexdigest(), "account": account, "mountpoint": str(mountpoint),
            "watchdog_seconds": int(watchdog), "shutdown_order_index": order[::-1].index(str(SERVICE))}


def measured_budget(config, rehearsal):
    if not isinstance(rehearsal, dict):
        raise ValueError("The original close timing must be a JSON object")
    elapsed = rehearsal.get("elapsed_ms")
    if (rehearsal.get("status") != "completed" or type(rehearsal.get("exit")) is not int or rehearsal["exit"] != 0
            or rehearsal.get("cohort_sha256") != config["cohort_sha256"] or rehearsal.get("boot") != config["boot"]
            or type(elapsed) is not int or elapsed < 0):
        raise ValueError("The measured close is not from this shutdown cohort on the current boot")
    remaining = config["watchdog_seconds"] * 1000 - elapsed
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


def measure_cohort(account, mountpoint, query=native):
    if (not mountpoint.is_relative_to(FIXTURE) or mountpoint == FIXTURE
            or mountpoint.resolve(strict=True) != mountpoint):
        raise ValueError("The close rehearsal requires a mountpoint inside the assigned shutdown fixture")
    administrator_path(mountpoint.parent)
    config = configured_cohort(account, mountpoint, query)
    mounts = mount_rows(query(["/sbin/mount", "-p"]), mountpoint)
    if (len(mounts) != 1 or re.fullmatch(r"/dev/md(?:0|[1-9][0-9]*)\.eli", mounts[0][0]) is None
            or mounts[0][2] != "fusefs" or "rw" not in mounts[0][3].split(",")):
        raise ValueError("The rehearsal requires the original writable GELI test mount")
    provider = Path(mounts[0][0])
    start = time.monotonic_ns()
    query(["/usr/sbin/service", "lurker_shutdown", "onestop"], timeout=config["watchdog_seconds"])
    elapsed = (time.monotonic_ns() - start + 999999) // 1000000
    if (mount_rows(query(["/sbin/mount", "-p"]), mountpoint)
            or os.path.lexists(provider) or os.path.lexists(provider.with_suffix(""))):
        raise ValueError("The rehearsal left the original mount or a GELI provider active")
    if configured_cohort(account, mountpoint, query) != config:
        raise ValueError("The configured shutdown cohort changed during the measured close")
    record = {"status": "completed", "exit": 0, "boot": config["boot"], "cohort_sha256": config["cohort_sha256"],
              "elapsed_ms": elapsed, "closed_provider": str(provider)}
    return measured_budget(config, record) | {"rehearsal": record}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True)
    parser.add_argument("--mountpoint", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rehearsal", type=Path, help="Administrator-owned timing receipt from the original cohort close")
    mode.add_argument("--measure", action="store_true", help="Close the assigned test fixture normally and measure the cohort")
    args = parser.parse_args()
    try:
        if platform.system() != "FreeBSD" or os.geteuid() != 0:
            raise ValueError("The shutdown cohort check requires a FreeBSD administrator")
        result = (measure_cohort(args.account, args.mountpoint) if args.measure
                  else configured_cohort(args.account, args.mountpoint))
        if args.rehearsal:
            receipt = json.loads(administrator_file(args.rehearsal))
            if not isinstance(receipt, dict):
                raise ValueError("The original close timing must be a JSON object")
            result = measured_budget(result, receipt.get("rehearsal", receipt))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    main()
