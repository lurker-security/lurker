#!/usr/bin/env python3
"""Commit the R03 payload and keep the SQLite mapping open until the executor closes the pipe."""

import json
import os
from pathlib import Path
import platform
import re
import resource
import sqlite3
import stat
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fsync_path(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def private_work_root(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Use an absolute canonical directory for the private test work")
    info = path.lstat()
    if info.st_uid != os.getuid() or info.st_mode != stat.S_IFDIR | 0o700:
        raise ValueError("The private test work directory must have mode 0700 and belong to the test login")
    return path


def sqlite_worker_mount(path):
    private_work_root(path.parent)
    if (path.name != "mounted vault" or path.resolve(strict=True) != path or not os.path.ismount(path)
            or re.fullmatch(r"lurker-folder-crash-(gocryptfs|cryfs|cryptomator)-[a-z0-9_]+", path.parent.name) is None):
        raise ValueError("The SQLite worker requires the mounted disposable folder vault")
    return path


def sqlite_worker(mountpoint):
    # The only application process with a live SHM mapping. It must not execute
    # a SQLite close/checkpoint after the filesystem server is killed.
    payload = (mountpoint / "durable data").read_bytes()
    connection = sqlite3.connect(mountpoint / "profile.sqlite")
    require(connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "SQLite WAL is unavailable")
    connection.execute("PRAGMA synchronous=FULL")
    require(connection.execute("PRAGMA synchronous").fetchone()[0] == 2, "SQLite FULL sync is unavailable")
    connection.execute("CREATE TABLE committed (id INTEGER PRIMARY KEY, value BLOB)")
    connection.execute("INSERT INTO committed VALUES (1, ?)", (payload,))
    connection.commit()
    for name in ("durable data", "profile.sqlite", "profile.sqlite-wal"):
        fsync_path(mountpoint / name)
    fsync_path(mountpoint)
    sizes = {name: (mountpoint / name).stat().st_size
             for name in ("durable data", "profile.sqlite", "profile.sqlite-wal", "profile.sqlite-shm")}
    print(json.dumps(sizes), flush=True)
    sys.stdin.buffer.read(1)
    os._exit(0)


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if len(sys.argv) != 3 or sys.argv[1] != "--sqlite-worker":
        raise SystemExit("Use --sqlite-worker with the assigned mount point")
    if platform.system() != "Linux" or not 0 < os.getuid() == os.geteuid():
        raise SystemExit("Use the assigned Linux login for the SQLite worker")
    try:
        mountpoint = sqlite_worker_mount(Path(sys.argv[2]))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
    sqlite_worker(mountpoint)
