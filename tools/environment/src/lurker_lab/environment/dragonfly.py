"""Load the stock DragonFly FUSE module and retain its boot setting."""

from pathlib import Path

from lurker_lab.common.records import atomic_json
from lurker_lab.common.dragonfly import EXPECTED, snapshot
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


def prepare(identity, journal, *, apply):
    before = snapshot()
    changes = []
    if before != EXPECTED and apply:
        if not before["device"]:
            # The 6.4 release omits fuse.ko. Keep FUSE blocked while preparing
            # the mapper, compiler and other independent development tools.
            paths = command(["/sbin/sysctl", "-n", "kern.module_path"]).stdout.strip().split(";")
            if not any((Path(root) / "fuse.ko").is_file() for root in paths if root.startswith("/")):
                return [], before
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
