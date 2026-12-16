"""Durability workload and readback inside an owned encrypted mount."""

import hashlib
import os
import secrets
import sqlite3
import stat
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fsync_path(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def application_workload(mountpoint, run_id, acknowledge):
    require(os.path.ismount(mountpoint), "The power-loss workload requires a mounted vault")
    payload = secrets.token_bytes(65536)
    temporary = mountpoint / "atomic.tmp"
    with temporary.open("wb") as output:
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
    temporary.rename(mountpoint / "durable record")
    fsync_path(mountpoint)
    connection = sqlite3.connect(mountpoint / "profile.sqlite")
    require(connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "SQLite WAL unavailable")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA wal_autocheckpoint=0")
    require(connection.execute("PRAGMA synchronous").fetchone()[0] == 2, "SQLite FULL unavailable")
    connection.execute("CREATE TABLE committed (id INTEGER PRIMARY KEY, value BLOB)")
    connection.execute("INSERT INTO committed VALUES (1, ?)", (payload,))
    connection.commit()
    database_files = ("profile.sqlite", "profile.sqlite-wal")
    for name in database_files:
        fsync_path(mountpoint / name)
    fsync_path(mountpoint)
    # Native encrypted-directory engines can expose reserved names in readdir
    # that do not resolve through the decrypted view. Measure only our files.
    sizes = {name: (mountpoint / name).stat().st_size
             for name in ("durable record", *database_files, "profile.sqlite-shm")}
    # Start an intentionally uncommitted transaction. Its visibility after
    # recovery is characterized separately and never counted as durable data.
    connection.execute("INSERT INTO committed VALUES (2, ?)", (secrets.token_bytes(8192),))
    dirty = (mountpoint / "unacknowledged writes").open("wb", buffering=0)
    dirty.write(secrets.token_bytes(32768))
    acknowledge({"status": "ready-for-abrupt-poweroff", "schema": 1,
               "run": run_id, "sha256": hashlib.sha256(payload).hexdigest(), "sizes": sizes,
               "durable": ["file-fsync", "rename-directory-fsync", "sqlite-FULL-WAL-commit"],
               "sqlite_connection_open": True, "global_sync": False, "clean_unmount": False,
               "created_ns": time.time_ns()})
    # Keep SQLite's connection, SHM and WAL alive. Never close/checkpoint in a
    # finally block: the administrator supplies the external power cut.
    while True:
        dirty.write(secrets.token_bytes(4096))
        dirty.seek(0)
        time.sleep(0.05)


def preserve_database(mountpoint, evidence):
    """Save the database and WAL before SQLite can replay or checkpoint them."""
    evidence.mkdir(mode=0o700)
    records = {}
    for name in ("profile.sqlite", "profile.sqlite-wal", "profile.sqlite-shm"):
        path = mountpoint / name
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            records[name] = None
            continue
        with os.fdopen(descriptor, "rb") as source:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode), "Unexpected recovery evidence type")
            digest = hashlib.sha256()
            with (evidence / name).open("xb") as output:
                while chunk := source.read(65536):
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
                require(output.tell() == before.st_size, "Recovery evidence size changed")
            after = os.fstat(descriptor)
            require(before.st_ctime_ns == after.st_ctime_ns and os.path.samestat(after, path.lstat()),
                    "Recovery evidence changed during capture")
            records[name] = {"bytes": before.st_size, "sha256": digest.hexdigest()}
    fsync_path(evidence)
    return records


def application_recovery(mountpoint, expected_digest):
    file_result, sqlite_result = {}, {}
    try:
        digest = hashlib.sha256((mountpoint / "durable record").read_bytes()).hexdigest()
        file_result["sha256"] = digest
        require(digest == expected_digest, "Acknowledged durable record changed")
        file_result["status"] = "passed"
    except (OSError, RuntimeError) as error:
        file_result.update(status="failed", error=str(error))

    try:
        database = mountpoint / "profile.sqlite"
        require(database.is_file(), "Acknowledged SQLite database is missing")
        connection = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)
        try:
            sqlite_result["integrity"] = [row[0] for row in connection.execute("PRAGMA integrity_check")]
            require(sqlite_result["integrity"] == ["ok"], "SQLite integrity failed")
            rows = connection.execute("SELECT id, value FROM committed ORDER BY id").fetchall()
            sqlite_result["row_ids"] = [row[0] for row in rows]
            sqlite_result["uncommitted_row_visible"] = sqlite_result["row_ids"].count(2)
            require(sqlite_result["uncommitted_row_visible"] == 0, "Uncommitted SQLite row became visible")
            require(sqlite_result["row_ids"] == [1] and isinstance(rows[0][1], bytes),
                    "Expected exactly one acknowledged SQLite row with a binary payload")
            sqlite_result["row_sha256"] = hashlib.sha256(rows[0][1]).hexdigest()
            require(sqlite_result["row_sha256"] == expected_digest, "Acknowledged SQLite row changed")
            sqlite_result["status"] = "passed"
        finally:
            connection.close()
    except (OSError, RuntimeError, sqlite3.Error) as error:
        sqlite_result.update(status="failed", error=str(error))
    return {"file": file_result, "sqlite": sqlite_result}
