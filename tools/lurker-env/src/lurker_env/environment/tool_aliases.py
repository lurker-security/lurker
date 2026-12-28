"""Give configured native executables their command names in the lab workspace."""

import os
import re
import tempfile
from pathlib import Path

from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.source import private_directory

from .probes import capability


def observe(directory, names):
    result = {}
    for name in names:
        path = directory / name
        if path.is_symlink():
            result[name] = os.readlink(path)
        elif path.exists():
            result[name] = "foreign file"
        else:
            result[name] = None
    return result


def prepare(host, cache_root, journal, *, apply):
    directory = Path(cache_root) / "tool-aliases"
    if directory.exists() or directory.is_symlink():
        private_directory(directory)
    expected = {}
    for name, target in host.tools.items():
        command = {"python": "python3", "maven": "mvn"}.get(name, name)
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.-]*", command):
            raise ValueError("invalid configured command name")
        if not Path(target).is_absolute():
            raise ValueError("configured tool target must be absolute")
        expected[command] = target
    state = directory / "aliases.json"
    previous = read_json(state)["entries"] if state.exists() else {}
    before = observe(directory, expected)
    changes = []
    blocked = []
    pending = []
    for name, target in expected.items():
        if before[name] == target:
            continue
        if before[name] is not None and previous.get(name) != before[name]:
            blocked.append(name)
        else:
            pending.append(name)
    if apply and pending:
        private_directory(directory)
        step = {"id": "tool-aliases", "owner": os.getuid(), "before": before,
                "requested": expected, "status": "started"}
        atomic_json(Path(journal) / "tool-aliases-step.json", step)
        for name in pending:
            with tempfile.TemporaryDirectory(prefix=".alias-", dir=directory) as temporary:
                link = Path(temporary) / "link"
                link.symlink_to(expected[name])
                os.replace(link, directory / name)
            previous[name] = expected[name]
            atomic_json(state, {"schema": 1, "entries": previous})
        step.update(observed=observe(directory, expected), status="ready")
        atomic_json(Path(journal) / "tool-aliases-step.json", step)
        changes.append(step)
    actual = observe(directory, expected)
    valid = actual == expected and not blocked
    record = capability("tools.configured-command-paths", expected, actual, valid,
                        "Reconcile foreign files in the task-owned tool alias directory, then apply setup.")
    return changes, record, str(directory)
