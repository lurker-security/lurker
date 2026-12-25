"""Observe DragonFly FUSE access without applying boot or device settings."""

from pathlib import Path
import stat


def last_setting(path, key):
    value = None
    source = Path(path)
    if source.exists():
        for line in source.read_text().splitlines():
            name, separator, item = line.partition("#")[0].partition("=")
            if separator and name.strip() == key:
                value = item.strip()
    return value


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
