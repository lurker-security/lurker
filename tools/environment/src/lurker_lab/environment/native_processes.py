"""Identify active native host tools before replacing their installed paths."""

from pathlib import Path
import re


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


def netbsd_library_mappings(output, identities):
    """Find native FUSE mappings, including renamed or truncated mapped files."""
    if not output.strip():
        raise ValueError("native NetBSD mapping inventory is empty")
    active = set()
    for line in output.splitlines():
        fields = line.split(maxsplit=5)
        if (len(fields) < 5 or not re.fullmatch(r"[0-9a-fA-F]+-[0-9a-fA-F]+", fields[0])
                or not re.fullmatch(r"[0-9a-fA-F]+:[0-9a-fA-F]+", fields[3]) or not fields[4].isdigit()):
            raise ValueError("native NetBSD mapping inventory is incomplete")
        major, minor = (int(value, 16) for value in fields[3].split(":"))
        identity = (major, minor, int(fields[4]))
        path = fields[5] if len(fields) == 6 else ""
        native = path.startswith(("/usr/lib/libpuffs.so.", "/usr/lib/libperfuse.so.", "/usr/lib/librefuse.so."))
        if native or identity in identities:
            active.add(path or "device/inode:" + ":".join(map(str, identity)))
    return sorted(active)
