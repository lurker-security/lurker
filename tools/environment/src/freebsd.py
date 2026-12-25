"""Prepare the documented FreeBSD user-mount and FUSE prerequisites."""

from pathlib import Path

from lurker_lab.common.dragonfly import last_setting
from lurker_lab.common.records import atomic_json
from .packages import command


CONFIGURE = r'''
set -eu
umask 022
check_file() {
    if [ -L "$1" ] || { [ -e "$1" ] && [ -z "$(find "$1" -prune -type f -user root ! -perm -0022)" ]; }; then
        printf 'unsafe native configuration file\n' >&2
        exit 73
    fi
}
case "$1" in
module)
    /sbin/kldstat -m fusefs >/dev/null 2>&1 || /sbin/kldload fusefs
    if [ "$2" = ready ]; then exit 0; fi
    check_file /etc/rc.conf
    /usr/sbin/sysrc 'kld_list+=fusefs'
    ;;
usermount)
    check_file /etc/sysctl.conf
    [ "$(/sbin/sysctl -n vfs.usermount)" = 1 ] || /sbin/sysctl vfs.usermount=1
    if [ "$2" = missing ]; then
        printf '\n# lurker-lab user mounts\nvfs.usermount=1\n' >> /etc/sysctl.conf
    fi
    ;;
*) exit 64;;
esac
'''


def snapshot():
    loaded = command(["/sbin/kldstat", "-m", "fusefs"], check=False).returncode == 0
    modules = command(["/usr/sbin/sysrc", "-n", "kld_list"], check=False).stdout.split()
    usermount = command(["/sbin/sysctl", "-n", "vfs.usermount"]).stdout.strip()
    loader = (last_setting("/boot/loader.conf.local", "fusefs_load")
              or last_setting("/boot/loader.conf", "fusefs_load") or "")
    return {
        "module": {"loaded": loaded, "at_boot": "fusefs" in modules or loader.strip('\"\'').upper() == "YES"},
        "usermount": {"live": usermount, "at_boot": last_setting("/etc/sysctl.conf", "vfs.usermount")},
    }


EXPECTED = {
    "module": {"loaded": True, "at_boot": True},
    "usermount": {"live": "1", "at_boot": "1"},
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
        boot = "ready" if observed[name]["at_boot"] == expected["at_boot"] else "missing"
        command([identity.sudo, "-n", "/bin/sh", "-c", CONFIGURE, "lurker-lab-freebsd", name, boot])
        observed = snapshot()
        step.update(observed=observed[name], status="ready")
        if observed[name] != expected:
            raise RuntimeError(f"FreeBSD {name} differs from its managed setting")
        atomic_json(path, step)
        changes.append(step)
    return changes, observed
