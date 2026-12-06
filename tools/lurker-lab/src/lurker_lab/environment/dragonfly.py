"""Load the stock DragonFly FUSE module and retain its boot setting."""

from pathlib import Path

from lurker_lab.common.records import atomic_json
from .freebsd import last_setting
from .packages import command


CONFIGURE = r'''
set -eu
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
'''


EXPECTED = {"device": True, "at_boot": "YES"}


def snapshot():
    value = last_setting("/boot/loader.conf", "fuse_load")
    return {"device": Path("/dev/fuse").exists(), "at_boot": value.strip("\"'") if value else None}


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
