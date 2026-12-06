"""Prepare the documented FreeBSD user-mount and FUSE prerequisites."""

from pathlib import Path
import stat

from lurker_lab.common.records import atomic_json
from .packages import command


CONFIGURE = r'''
set -eu
umask 022
check_file() {
    if [ -e "$1" ] && { [ -L "$1" ] || [ -z "$(find "$1" -prune -type f -user root ! -perm -0022)" ]; }; then
        printf 'unsafe native configuration file\n' >&2
        exit 73
    fi
}
case "$1" in
module)
    /sbin/kldstat -m fusefs >/dev/null 2>&1 || /sbin/kldload fusefs
    check_file /etc/rc.conf
    /usr/sbin/sysrc 'kld_list+=fusefs'
    ;;
usermount)
    check_file /etc/sysctl.conf
    /sbin/sysctl vfs.usermount=1
    if [ "$(awk -F= '/^[[:space:]]*vfs[.]usermount[[:space:]]*=/{v=$2; gsub(/[[:space:]]/,"",v)} END{print v}' /etc/sysctl.conf 2>/dev/null || true)" != 1 ]; then
        printf '\n# lurker-lab user mounts\nvfs.usermount=1\n' >> /etc/sysctl.conf
    fi
    ;;
device)
    check_file /etc/devfs.conf
    test -c /dev/fuse
    chmod 0666 /dev/fuse
    if [ "$(awk '$1=="perm" && $2=="fuse" {v=$3} END{print v}' /etc/devfs.conf)" != 0666 ]; then
        printf '\n# lurker-lab FUSE access\nperm fuse 0666\n' >> /etc/devfs.conf
    fi
    ;;
*) exit 64;;
esac
'''


def last_setting(path, key):
    value = None
    source = Path(path)
    if source.exists():
        for line in source.read_text().splitlines():
            name, separator, item = line.partition("=")
            if separator and name.strip() == key:
                value = item.strip()
    return value


def snapshot():
    loaded = command(["/sbin/kldstat", "-m", "fusefs"], check=False).returncode == 0
    modules = command(["/usr/sbin/sysrc", "-n", "kld_list"], check=False).stdout.split()
    usermount = command(["/sbin/sysctl", "-n", "vfs.usermount"]).stdout.strip()
    device = Path("/dev/fuse")
    mode = stat.S_IMODE(device.stat().st_mode) if device.exists() else None
    device_rule = None
    for line in Path("/etc/devfs.conf").read_text().splitlines():
        fields = line.split()
        if fields[:2] == ["perm", "fuse"] and len(fields) >= 3:
            device_rule = fields[2]
    return {
        "module": {"loaded": loaded, "at_boot": "fusefs" in modules},
        "usermount": {"live": usermount, "at_boot": last_setting("/etc/sysctl.conf", "vfs.usermount")},
        "device": {"mode": mode, "rule": device_rule},
    }


EXPECTED = {
    "module": {"loaded": True, "at_boot": True},
    "usermount": {"live": "1", "at_boot": "1"},
    "device": {"mode": 0o666, "rule": "0666"},
}


def prepare(identity, journal, *, apply):
    changes = []
    observed = snapshot()
    for name, expected in EXPECTED.items():
        if observed[name] == expected or not apply:
            continue
        step = {"id": "freebsd-" + name, "owner": "root", "before": observed[name],
                "requested": expected, "status": "started"}
        path = Path(journal) / (step["id"] + ".json")
        atomic_json(path, step)
        command([identity.sudo, "-n", "/bin/sh", "-c", CONFIGURE, "lurker-lab-freebsd", name])
        observed = snapshot()
        step.update(observed=observed[name], status="ready")
        if observed[name] != expected:
            raise RuntimeError(f"FreeBSD {name} differs from its managed setting")
        atomic_json(path, step)
        changes.append(step)
    return changes, observed
