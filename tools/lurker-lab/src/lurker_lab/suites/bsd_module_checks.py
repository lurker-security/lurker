"""Inspect the current BSD kernel before using an assigned storage fixture."""

CHECK_DRAGONFLY_MAPPER = r"""
set -eu
test -c /dev/mapper/control
targets=$(/sbin/dmsetup targets)
for target in crypt linear; do
    printf '%s\n' "$targets" | /usr/bin/grep -q "^${target}[[:space:]]"
done
"""


def check_filesystem_module(case, system, filesystem, environment, after_reboot):
    if system == "FreeBSD" and filesystem == "hammer2":
        argv = ["/sbin/kldstat", "-n", "hammer2.ko"]
    elif system == "NetBSD" and filesystem in {"hammer2", "zfs"}:
        argv = ["/bin/sh", "-ec", '/sbin/modstat | /usr/bin/grep -q "^$1[[:space:]]"', "check-module", filesystem]
    else:
        return
    label = ("reboot-" if after_reboot else "") + "check-" + filesystem + "-module"
    result = case.operation(label, argv, case.work, environment, timeout_seconds=30)
    if result["status"] != "completed" or result["exit"] != 0 or case.retained:
        case.block("setup", {"capability": system.lower() + "." + filesystem + "-module"})
