"""Load the stock DragonFly FUSE module and retain its boot setting."""

from pathlib import Path
import stat

from lurker_lab.common.records import atomic_json
from .freebsd import last_setting
from .packages import command


CONFIGURE = r'''
set -eu
umask 022
if [ ! -c /dev/fuse ]; then /sbin/kldload fuse; fi
test -c /dev/fuse
config=/boot/loader.conf
if [ -e "$config" ] && { [ -L "$config" ] || [ -z "$(find "$config" -prune -type f -user root ! -perm -0022)" ]; }; then
    printf 'unsafe native loader configuration\n' >&2
    exit 73
fi
if [ "$(awk -F= '/^[[:space:]]*fuse_load[[:space:]]*=/{v=$2; gsub(/[[:space:]\042\047]/,"",v)} END{print v}' "$config" 2>/dev/null || true)" != YES ]; then
    printf '\n# lurker-lab stock FUSE\nfuse_load="YES"\n' >> "$config"
fi
config=/etc/devfs.conf
if [ -e "$config" ] && { [ -L "$config" ] || [ -z "$(find "$config" -prune -type f -user root ! -perm -0022)" ]; }; then
    printf 'unsafe native devfs configuration\n' >&2
    exit 73
fi
chmod 0666 /dev/fuse
if [ "$(awk '$1=="perm" && $2=="fuse" {v=$3 " " $4} END{print v}' "$config" 2>/dev/null || true)" != 'root:operator 0666' ]; then
    printf '\n# lurker-lab FUSE access\nperm fuse root:operator 0666\n' >> "$config"
fi
'''


EXPECTED = {"device": True, "at_boot": "YES", "mode": 0o666, "rule": "root:operator 0666"}


def snapshot():
    value = last_setting("/boot/loader.conf", "fuse_load")
    device = Path("/dev/fuse")
    rule = None
    config = Path("/etc/devfs.conf")
    if config.exists():
        for line in config.read_text().splitlines():
            fields = line.split()
            if fields[:2] == ["perm", "fuse"] and len(fields) >= 4:
                rule = " ".join(fields[2:4])
    return {"device": device.exists(), "at_boot": value.strip("\"'") if value else None,
            "mode": stat.S_IMODE(device.stat().st_mode) if device.exists() else None, "rule": rule}


def prepare(identity, journal, *, apply):
    before = snapshot()
    changes = []
    if before != EXPECTED and apply:
        step = {"id": "dragonfly-stock-fuse", "owner": "root", "before": before,
                "requested": EXPECTED, "status": "started"}
        path = Path(journal) / "dragonfly-stock-fuse.json"
        atomic_json(path, step)
        command([identity.sudo, "-n", "/bin/sh", "-c", CONFIGURE, "lurker-lab-dragonfly"])
        observed = snapshot()
        if observed != EXPECTED:
            raise RuntimeError("DragonFly stock FUSE differs from its managed setting")
        step.update(observed=observed, status="ready")
        atomic_json(path, step)
        changes.append(step)
    return changes, snapshot()
