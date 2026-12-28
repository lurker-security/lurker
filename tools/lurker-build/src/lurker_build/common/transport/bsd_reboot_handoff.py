"""Check the root-owned handoff under the original BSD machine lock."""

from lurker_build.common.records import load_json


def confirmed_bsd_handoff(active, owner, boot, root_path):
    import os
    import re

    marker = active / 'reboot-handoff'
    if not (marker / 'boot').exists():
        return False
    previous = root_path(marker / 'from', single=True).read_text().strip()
    return (re.fullmatch('[1-9][0-9]{0,18}', previous) is not None and previous != boot
            and load_json(root_path(marker / 'owner.json', single=True).read_bytes()) == owner
            and root_path(marker / 'release', single=True).read_text().strip() == os.uname().release
            and root_path(marker / 'boot', single=True).read_text().strip() == boot)
