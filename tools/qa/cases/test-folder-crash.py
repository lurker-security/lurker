#!/usr/bin/env python3
"""Opt-in Linux daemon SIGKILL recovery tests on private disposable vaults.

Kills only the verified foreground backend recorded for this disposable vault.
Uses normal CLI unmount, never force/lazy detach or filesystem repair. Retains
failed fixtures and reports durability failures as failures, including CryFS.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import secrets
import select
import resource
import sys
import signal
import sqlite3
import shutil
import stat
import subprocess
import tempfile
import time

SPEC = importlib.util.spec_from_file_location("folder_cli_test", Path(__file__).with_name("test-folder-backends.py"))
CLI_TEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI_TEST)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def proc_identity(pid):
    text = Path(f"/proc/{pid}/stat").read_text()
    fields = text.rsplit(") ", 1)[1].split()
    status = Path(f"/proc/{pid}/status").read_text()
    uids = next(line for line in status.splitlines() if line.startswith("Uid:")).split()[1:]
    return {"birth": fields[19], "state": fields[0], "uids": [int(value) for value in uids]}


def owned_session(vault, mountpoint):
    directory = Path(f"/run/lurker-run/{os.geteuid()}/folders")
    state = directory.stat()
    require(state.st_uid == os.geteuid() and not state.st_mode & 0o077, "Session directory is not private")
    matches = []
    for path in directory.glob("session-*/session.json"):
        record = json.loads(path.read_text())
        if record["source"] == str(vault) and record["mountpoint"] == str(mountpoint):
            matches.append((path, record))
    require(len(matches) == 1, "Vault must have exactly one owned session")
    path, record = matches[0]
    metadata = vault.stat()
    require(record["source_identity"] == {"device": metadata.st_dev, "inode": metadata.st_ino},
            "Recorded vault identity changed")
    require(record["mount_identity"] and record["process"], "Unconfirmed session cannot authorize a kill")
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    require(record["mount_identity"] in mounts, "Recorded kernel mount identity changed")
    return path, record


def kill_recorded_daemon(record):
    process = record["process"]
    pid = process["pid"]
    require(type(pid) is int and pid > 1 and pid not in (os.getpid(), os.getppid()),
            "Recorded backend PID is unsafe")
    current = proc_identity(pid)
    require(current["birth"] == process["birth"] and current["uids"] == [os.geteuid()] * 4,
            "Recorded backend identity changed")
    # pidfd binds the signal to the opened process rather than a reusable PID.
    descriptor = os.pidfd_open(pid)
    try:
        current = proc_identity(pid)
        require(current["birth"] == process["birth"] and current["uids"] == [os.geteuid()] * 4,
                "Backend identity changed after opening its process descriptor")
        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        require(select.select([descriptor], [], [], 15)[0], "Owned backend did not exit")
    finally:
        os.close(descriptor)
    return {"pid": pid, "birth": process["birth"], "uid": os.geteuid(), "signal": "SIGKILL", "pidfd": True}


def verify_failed_close(outcome, session_path, record, mounts):
    if outcome.returncode <= 0 or "backend close failed" not in outcome.stderr:
        raise ValueError("Normal close did not report the abnormal backend exit")
    if record["mount_identity"] in mounts:
        raise ValueError("The original mount remains after the failed close")
    archive = session_path.parent.with_name("failed-" + session_path.parent.name)
    saved = json.loads((archive / "session.json").read_text())
    identity = ("backend", "source", "source_identity", "mountpoint", "process")
    if any(saved[name] != record[name] for name in identity):
        raise ValueError("The failed close archive does not identify the original session")
    receipt = {"unclean_close_reported": True, "backend_exit_evidence": str(archive)}
    try:
        terminal = json.loads((archive / "backend-result.json").read_text())
    except FileNotFoundError:
        if "Backend exit result is unavailable" not in outcome.stderr:
            raise ValueError("Normal close did not explain the missing backend exit result") from None
        return receipt | {"backend_terminal_result": "unavailable"}
    if type(terminal.get("signal")) is not int or terminal["signal"] != signal.SIGKILL or terminal["code"] is not None:
        raise ValueError("The archived backend result does not show the assigned SIGKILL")
    return receipt | {"backend_terminal_result": "signaled", "backend_exit_signal": terminal["signal"]}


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


def save_committed_database(mountpoint, evidence):
    # SQLite owns recovery of its shared-memory file. Preserve only the
    # database and WAL bytes that the workload explicitly synchronized.
    evidence.mkdir(mode=0o700)
    for name in ("profile.sqlite", "profile.sqlite-wal"):
        if (mountpoint / name).is_file():
            shutil.copyfile(mountpoint / name, evidence / name)


def check(cli, backend, root):
    phase = "create"
    result = {"backend": backend, "retained": str(root)}
    secret = "crash-test-" + secrets.token_urlsafe(32)
    vault, mountpoint = root / "encrypted vault", root / "mounted vault"
    worker = None
    try:
        CLI_TEST.terminal([cli, "create", "--method", backend, str(vault)], [secret, secret])
        phase = "mount"
        CLI_TEST.terminal([cli, "mount", "--method", backend, str(vault), str(mountpoint)], [secret])
        phase = "committed-workload"
        payload = bytes(range(256)) * 32
        result["committed_sha256"] = hashlib.sha256(payload).hexdigest()
        (mountpoint / "atomic.tmp").write_bytes(payload)
        fsync_path(mountpoint / "atomic.tmp")
        (mountpoint / "atomic.tmp").rename(mountpoint / "durable data")
        fsync_path(mountpoint)
        worker = subprocess.Popen([sys.executable, __file__, "--sqlite-worker", str(mountpoint)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        require(select.select([worker.stdout], [], [], 45)[0], "SQLite worker did not finish its committed workload")
        readiness = worker.stdout.readline(8192)
        require(readiness, "SQLite worker exited before confirming fsync")
        result["before_kill_sizes"] = json.loads(readiness)
        result["fsync_complete"] = True
        phase = "verified-daemon-kill"
        session_path, record = owned_session(vault, mountpoint)
        require(record["backend"] == backend, "Recorded session backend differs from the test backend")
        result["killed"] = kill_recorded_daemon(record)
        # A live SQLite SHM mapping can SIGBUS after its FUSE server dies.
        # Tell the blocked application worker to exit without SQLite cleanup;
        # its writable descriptors stayed open until after the daemon kill.
        worker.stdin.write(b"x")
        worker.stdin.flush()
        worker.stdin.close()
        require(worker.wait(timeout=15) == 0, "SQLite worker failed while dropping dead-FUSE mappings")
        worker = None
        try:
            mountpoint.stat()
        except OSError as error:
            result["dead_mount_stat_errno"] = error.errno
        phase = "normal-unmount"
        # A dead FUSE mount may return ENOTCONN when its path is inspected.
        # The original ciphertext path remains available for normal close.
        close = subprocess.run([cli, "unmount", "--method", backend, str(vault)],
                               capture_output=True, text=True, timeout=45)
        result["normal_close_exit"] = close.returncode
        result["normal_close_diagnostic"] = close.stderr.replace(secret, "<redacted>")[-1500:]
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
        result.update(verify_failed_close(close, session_path, record, mounts))
        phase = "reopen-vault"
        CLI_TEST.terminal([cli, "mount", "--method", backend, str(vault), str(mountpoint)], [secret])
        phase = "save-committed-database"
        result["reopened_entries"] = {path.name: path.stat().st_size for path in mountpoint.iterdir()}
        save_committed_database(mountpoint, root / "evidence")
        phase = "reopen-durability"
        require((mountpoint / "durable data").read_bytes() == payload, "Committed file changed after daemon crash")
        require((mountpoint / "profile.sqlite").stat().st_size, "Committed SQLite database is empty after daemon crash")
        with closing(sqlite3.connect((mountpoint / "profile.sqlite").as_uri() + "?mode=rw", uri=True)) as connection:
            require(connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "SQLite integrity check failed")
            require(connection.execute("SELECT value FROM committed WHERE id=1").fetchone() == (payload,),
                    "Committed SQLite row changed after daemon crash")
        phase = "final-close"
        CLI_TEST.terminal([cli, "unmount", str(mountpoint)])
        result.update(status="passed", checks=10, wal="FULL/uncheckpointed-before-kill", repair=False)
        shutil.rmtree(root)
        result.pop("retained", None)
    except Exception as error:
        result.update(status="failed", failed_stage=phase, error=str(error).replace(secret, "<redacted>")[:2048])
    finally:
        if worker is not None and worker.poll() is None:
            # No signal or SQLite finalizer is needed, even when the test aborts.
            worker.stdin.write(b"x")
            worker.stdin.flush()
            worker.stdin.close()
            worker.wait(timeout=15)
        if result.get("status") != "passed":
            # Explicit backend prevents an absent folder session from falling
            # through to a privileged auto-detection route during cleanup.
            try:
                cleanup = subprocess.run([cli, "unmount", "--method", backend, str(vault)],
                                         capture_output=True, text=True, timeout=45)
                result["ordinary_cleanup_exit"] = cleanup.returncode
                if cleanup.returncode:
                    result["ordinary_cleanup_error"] = cleanup.stderr.replace(secret, "<redacted>")[-1000:]
            except subprocess.TimeoutExpired:
                result["ordinary_cleanup_error"] = "Normal cleanup timed out; fixture retained"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("backends", nargs="+", choices=["gocryptfs", "cryfs", "cryptomator"])
    parser.add_argument("--runtime-tests", action="store_true", required=True)
    parser.add_argument("--source-commit")
    parser.add_argument("--work-root", type=Path, help="Assigned private work directory with mode 0700")
    args = parser.parse_args()
    if platform.system() != "Linux" or not 0 < os.getuid() == os.geteuid():
        parser.error("Use a dedicated Linux test host as its ordinary user")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        parser.error("Verified process signalling requires Linux pidfd support")
    try:
        work = private_work_root(args.work_root) if args.work_root is not None else Path("/tmp")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    cli = str(args.cli.resolve())
    failed = False
    for backend in args.backends:
        root = Path(tempfile.mkdtemp(prefix=f"lurker-folder-crash-{backend}-", dir=work))
        start = time.monotonic()
        result = check(cli, backend, root)
        result.update(source_commit=args.source_commit, cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
                      duration_seconds=round(time.monotonic() - start, 2), os=platform.system(), kernel=platform.release())
        print(json.dumps(result), flush=True)
        failed |= result["status"] != "passed"
    return int(failed)


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if len(sys.argv) == 3 and sys.argv[1] == "--sqlite-worker":
        if platform.system() != "Linux" or not 0 < os.getuid() == os.geteuid():
            raise SystemExit("Use the assigned Linux login for the SQLite worker")
        try:
            mountpoint = sqlite_worker_mount(Path(sys.argv[2]))
        except (OSError, ValueError) as error:
            raise SystemExit(str(error)) from None
        sqlite_worker(mountpoint)
    raise SystemExit(main())
