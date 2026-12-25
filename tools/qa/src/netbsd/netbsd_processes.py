"""Observe NetBSD native mapped files and open descriptors before removal."""

from pathlib import Path

from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references


def active_references(paths, query):
    return bsd_active_references(paths, query, 'NetBSD')


def cryfs_process_snapshot(operation, case, inputs, environment, label):
    argv = ["/bin/ps", "-ax", "-o", "pid=", "-o", "lstart=", "-o", "comm="]
    result = operation(label, argv, inputs.source, environment, timeout_seconds=30)
    with Path(result["log"]).open("rb") as stream:
        output = stream.read(1024 * 1024 + 1)
    if result["status"] != "completed" or result["exit"] != 0 or not output.strip() or len(output) > 1024 * 1024 or case.retained:
        raise ValueError("NetBSD CryFS process inventory is unavailable")
    processes = {}
    seen = set()
    for line in output.decode("utf-8", errors="strict").splitlines():
        row = line.split(maxsplit=6)
        if not row or not row[0].isdigit() or row[0] in seen:
            raise ValueError("NetBSD process inventory contains a missing or repeated PID")
        seen.add(row[0])
        # Only this completed ps can prove its own exit without a second query.
        if row == [str(result["process"]["pid"]), "-", "/bin/ps"]:
            continue
        if len(row) != 7 or row[1] == "-":
            raise ValueError("NetBSD process inventory contains an ambiguous process identity")
        if Path(row[6]).name == "cryfs":
            processes[row[0]] = " ".join(row[1:6])
    return processes
