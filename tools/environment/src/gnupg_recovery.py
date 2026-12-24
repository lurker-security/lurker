"""Reconcile only the failed setup operation's recorded private GnuPG fixture."""

import os
from pathlib import Path
import shutil
import subprocess

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.checks.gnupg_probe import close_agent
from lurker_lab.common.checks.probe_commands import ProbeCommands


def references(home):
    result = subprocess.run(["ps", "-axww", "-o", "pid=", "-o", "command="],
                            capture_output=True, text=True, check=True, timeout=30)
    names = {str(home), str(home.resolve())}
    active = []
    for line in result.stdout.splitlines():
        fields = line.split(maxsplit=1)
        if not fields or not fields[0].isdigit():
            raise ValueError("native GnuPG process inventory is incomplete")
        if len(fields) == 2 and any(name in fields[1] for name in names):
            active.append(int(fields[0]))
    return active


def reconcile(root, *, temp_root=None):
    root = Path(root).resolve()
    source = root / "gnupg-probe.json"
    original = read_json(source)
    digest = sha256_file(source)
    observed = original["observed"]
    home = Path(observed["retained_keyring"])
    fixture = home.parent
    state = root / "gnupg-recovery.json"
    prior = read_json(state) if state.exists() else None
    if prior:
        if prior["original_sha256"] != digest:
            return {"status": "blocked", "reason": "GnuPG recovery source receipt changed"}
        if prior["status"] == "ready" and not fixture.exists() and not references(home):
            return prior
    if not home.is_absolute() or home.name != "keyring" or fixture.is_symlink() or home.is_symlink():
        return {"status": "blocked", "reason": "invalid recorded GnuPG fixture path"}
    if not fixture.is_dir() or not home.is_dir():
        return {"status": "blocked", "reason": "recorded GnuPG fixture is absent without a cleanup receipt"}
    info = fixture.stat()
    home_info = home.stat()
    if (info.st_uid != os.getuid() or info.st_mode & 0o077
            or home_info.st_uid != os.getuid() or home_info.st_mode & 0o077):
        return {"status": "blocked", "reason": "recorded GnuPG fixture ownership changed"}
    expected = original.get("fixture")
    if expected:
        measured = {"path": str(fixture), "uid": info.st_uid, "device": info.st_dev, "inode": info.st_ino}
        if (expected != measured or not temp_root or fixture.parent.resolve() != Path(temp_root).resolve()
                or not fixture.name.startswith("ll-gpg-")):
            return {"status": "blocked", "reason": "recorded GnuPG fixture identity changed"}
    elif fixture.parent.resolve() != root or not fixture.name.startswith("gnupg-probe-"):
        return {"status": "blocked", "reason": "legacy GnuPG fixture does not belong to this setup operation"}
    else:
        expected = {"path": str(fixture), "uid": info.st_uid, "device": info.st_dev, "inode": info.st_ino}
    if (original.get("agent") or {}).get("home") not in (None, str(home)):
        return {"status": "blocked", "reason": "GnuPG agent home differs from its retained fixture"}
    gpgconf = Path(observed["path"]).resolve().with_name("gpgconf")
    if not os.access(gpgconf, os.X_OK):
        return {"status": "blocked", "reason": "recorded GnuPG helper is unavailable"}
    trace = ProbeCommands(fixture, dict(os.environ, GNUPGHOME=str(home), LC_ALL="C"))
    record = {"schema": 1, "original_sha256": digest, "fixture": expected, "status": "blocked"}
    atomic_json(state, record)
    stopped = close_agent(gpgconf, home, trace)
    active = references(home)
    record.update(commands=trace.records, agent=getattr(trace, "agent_identity", None), active_pids=active)
    if stopped and not active:
        current = fixture.stat()
        if (current.st_uid, current.st_dev, current.st_ino) != (expected["uid"], expected["device"], expected["inode"]):
            raise ValueError("private GnuPG fixture changed before cleanup")
        shutil.rmtree(fixture)
        record["status"] = "ready"
    atomic_json(state, record)
    return record
