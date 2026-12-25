"""Observe native BSD executable and mapped-file references before package changes."""


def active_references(paths, query, *, product_wide=True):
    # Keep this function self-contained for the fixed administrator program.
    import os
    from pathlib import Path
    import platform
    import time

    products = {"lurker", "lurker-helper", "lurker-desktop"}
    processes, observations = set(), 0
    listing = query(["/bin/ps", "-ax", "-o", "pid=", "-o", "comm="])
    if listing["exit"] != 0 or listing["stderr"]:
        raise ValueError("native BSD process inventory is unavailable")
    for line in listing["stdout"].splitlines():
        row = line.strip().split(maxsplit=1)
        if len(row) != 2:
            raise ValueError("native BSD process inventory is malformed")
        pid = int(row[0])
        if pid > 0:
            observations += 1
            if product_wide and (Path(row[1]).name in products or row[1].startswith("/usr/local/libexec/lurker/")):
                processes.add(pid)
    if observations == 0:
        raise ValueError("native BSD process inventory is empty")
    system = platform.system()
    if system == "DragonFly":
        # DragonFly's filename filter can omit a live mapped vnode. Its wide
        # native PATH inventory includes that vnode without the broken filter.
        result = query(["/usr/bin/fstat", "-m", "-w"])
        lines = result["stdout"].splitlines()
        if (result["exit"] != 0 or result["stderr"] or not any(line.strip() for line in lines[1:])
                or lines[0].split()[:5] != ["USER", "CMD", "PID", "FD", "PATH"]):
            raise ValueError("native DragonFly mapped-file inventory is unavailable")
        expected = set(map(str, paths))
        for value in expected:
            if not Path(value).is_absolute() or ".." in Path(value).parts or any(char.isspace() for char in value):
                raise ValueError("native DragonFly reference path is ambiguous")
        for line in lines[1:]:
            row = line.split()
            if not row:
                continue
            if len(row) < 5 or not row[2].isdigit():
                raise ValueError("native DragonFly mapped-file ownership cannot be identified")
            path = row[4]
            if (path in expected or (not product_wide and any(path.startswith(value + "/") for value in expected))
                    or (product_wide and path.startswith(("/usr/local/libexec/lurker/", "/usr/local/share/lurker/")))):
                processes.add(int(row[2]))
        return {"schema": 1, "processes": sorted(processes), "observed_processes": observations, "file_probes": 1}
    # Native fstat filters by vnode identity and includes memory-mapped files.
    # Bounded argument batches avoid relying on textual device/inode formats.
    pending, length, probes = [], 0, 0

    def inspect(batch):
        nonlocal probes
        transient = {"fstat: kinfo_getfile(): No such process\n", "fstat: kinfo_getfile(): Device busy\n"}
        for attempt in range(8):
            result = query(["/usr/bin/fstat", "-m", *batch])
            probes += 1
            lines = result["stdout"].splitlines()
            if result["exit"] != 0 or not lines:
                raise ValueError("native BSD mapped-file inventory is unavailable")
            header = lines[0].split()
            if header[:4] != ["USER", "CMD", "PID", "FD"] or header[-1] != "NAME":
                raise ValueError("native BSD mapped-file inventory has an unknown format")
            if not result["stderr"]:
                break
            warnings = result["stderr"].splitlines(keepends=True)
            # FreeBSD can lose access to a process during enumeration. An
            # empty noisy scan is incomplete until a quiet scan succeeds.
            if (system != "FreeBSD" or any(line.strip() for line in lines[1:]) or not warnings
                    or any(line not in transient for line in warnings)):
                raise ValueError("native BSD mapped-file inventory is unavailable")
            if attempt < 7:
                time.sleep(0.05 * (attempt + 1))
        else:
            raise ValueError("native FreeBSD mapped-file inventory did not settle")
        for line in lines[1:]:
            if not line.strip():
                continue
            row = line.split()
            if len(row) < 4 or not row[2].isdigit() or int(row[2]) <= 0:
                raise ValueError("native BSD mapped-file ownership cannot be identified")
            processes.add(int(row[2]))

    for value in sorted(set(paths)):
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("native BSD reference probe requires an absolute payload path")
        if not os.path.lexists(path):
            continue
        size = len(os.fsencode(path)) + 1
        if size > 32768:
            raise ValueError("native BSD reference path exceeds its argument bound")
        if pending and length + size > 32768:
            inspect(pending)
            pending, length = [], 0
        pending.append(str(path))
        length += size
    if pending:
        inspect(pending)
    return {"schema": 1, "processes": sorted(processes), "observed_processes": observations, "file_probes": probes}
