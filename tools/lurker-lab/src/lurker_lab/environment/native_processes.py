"""Identify active native host tools before replacing their installed paths."""

from pathlib import Path


def freebsd_executable_users(data, identity, binary):
    rows = data["procstat"]["binary"]
    if not isinstance(rows, dict) or not rows:
        raise ValueError("native FreeBSD executable inventory is incomplete")
    active = set()
    for key, record in rows.items():
        pid, command, path = record["process_id"], record["command"], record["pathname"]
        if (not isinstance(pid, int) or isinstance(pid, bool) or pid < 0 or str(pid) != key
                or not isinstance(command, str) or not isinstance(path, str)):
            raise ValueError("invalid native FreeBSD executable identity")
        if command.startswith(binary):
            active.add(pid)
        if path == "-":
            continue
        if not Path(path).is_absolute():
            raise ValueError("native FreeBSD executable path is not absolute")
        try:
            info = Path(path).stat()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if (info.st_dev, info.st_ino) == identity:
            active.add(pid)
    return sorted(active)


def linux_executable_users(identity, binary, proc_root="/proc"):
    root = Path(proc_root)
    if not root.is_dir():
        raise ValueError("native Linux process inventory is unavailable")
    active, observed = set(), 0
    for path in root.glob("[0-9]*/exe"):
        try:
            name, info = str(path.readlink()), path.stat()
        except (FileNotFoundError, ProcessLookupError):
            continue
        observed += 1
        if Path(name.removesuffix(" (deleted)")).name.startswith(binary) or (info.st_dev, info.st_ino) == identity:
            active.add(int(path.parent.name))
    if not observed:
        raise ValueError("native Linux executable inventory is empty")
    return sorted(active)
