#!/usr/bin/env python3
"""Mounted directory-backend storage qualification on a private Linux tmpfs.

Never mounts filesystems, changes quotas, fills ordinary host storage, forces an
unmount, repairs data, or kills a backend. Retains every fixture and JSON result.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import pwd
import sqlite3
import subprocess

SPEC = importlib.util.spec_from_file_location("folder_cli_test", Path(__file__).with_name("folder_terminal.py"))
CLI_TEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI_TEST)
SPEC = importlib.util.spec_from_file_location("linux_package", Path(__file__).with_name("linux_package.py"))
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)

TEST_ROOT = Path("/srv/build/lurker/workspace/test")

BACKENDS = {
    "cryfs": "cryfs",
    "gocryptfs": "gocryptfs",
    "cryptomator": "cryptomator/lurker-cryptomator",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fsync(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def fixture_backing(path):
    root = path.resolve(strict=True)
    if path.is_symlink() or root.parent != TEST_ROOT or not root.name.startswith("lurker-folder-fault-"):
        raise ValueError("Use a private /srv/build/lurker/workspace/test/lurker-folder-fault-* fixture")
    backing = root / "backing"
    for directory in (root, backing):
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("Use real fixture and backing directories")
        info = directory.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("The fixture and backing must belong to the login user and be private")
    mountpoint = root / "mount"
    if mountpoint.is_symlink() or (mountpoint.exists() and (
            not mountpoint.is_dir() or os.path.ismount(mountpoint) or any(mountpoint.iterdir()))):
        raise ValueError("The fixture mountpoint must be absent or an empty unmounted directory")
    report = root / "result.json"
    if (not os.path.ismount(backing) or backing.stat().st_dev == root.stat().st_dev
            or any(backing.iterdir()) or report.exists() or report.is_symlink()):
        raise ValueError("Use a new fixture with a separate, empty backing mount")
    # statfs.f_type is the first native long; reserve ample space for the rest.
    fields = (ctypes.c_long * 64)()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.statfs(os.fsencode(backing), ctypes.byref(fields)) != 0:
        raise OSError(ctypes.get_errno(), "Could not inspect backing filesystem")
    capacity = os.statvfs(backing)
    size = capacity.f_blocks * capacity.f_frsize
    if fields[0] != 0x01021994 or not 0 < size <= 16 * 1024 * 1024:
        raise ValueError("Only a finite tmpfs of at most 16 MiB may be filled")
    return root, backing, size


def write_synced(path, payload):
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def check_prefix(path, expected):
    try:
        with path.open("rb") as stream:
            return {"matches": stream.read(len(expected)) == expected}
    except OSError as error:
        return {"matches": False, "errno": error.errno}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--type", choices=BACKENDS, default="cryfs")
    parser.add_argument("--commit", help="Exact source commit of the installed package")
    parser.add_argument("--fault", choices=["create", "append"], default="create")
    parser.add_argument("--runtime-tests", action="store_true", required=True)
    args = parser.parse_args()
    if platform.system() != "Linux" or os.geteuid() == 0 or platform.node().split(".")[0] == "endeavour":
        parser.error("Use a dedicated Linux native host as its ordinary user")
    kind = args.type
    append = args.fault == "append"
    try:
        root, backing, size = fixture_backing(args.fixture)
        cli_path = args.cli.resolve(strict=True)
        for name in list(os.environ):
            if name.startswith(("LURKER_", "LD_")) or name in ("JAVA_HOME", "CLASSPATH"):
                os.environ.pop(name)
        if not args.commit or cli_path.name != "lurker" or cli_path.parent.name != "bin":
            raise ValueError("The packaged route needs an installed CLI and its exact --commit")
        prefix = cli_path.parent.parent
        manifest = PACKAGE.verified_package(prefix, args.commit)
        if kind not in manifest["selected_backends"]:
            raise ValueError("Backend absent from verified package: " + kind)
        engine = "libexec/lurker/backends/" + BACKENDS[kind]
        backend_hash = manifest["files"][engine]["sha256"]
    except (KeyError, OSError, ValueError) as error:
        parser.error(str(error))
    cli = str(cli_path)
    vault, mountpoint = backing / "vault", root / "mount"
    secret = "Lurker finite-storage disposable regression only"
    result = {"schema": 1, "backend": kind, "backend_sha256": backend_hash, "cli_sha256": PACKAGE.digest(cli_path),
              "source_commit": args.commit, "installed_package": True,
              "fixture": str(root), "capacity_bytes": size, "repair": False, "fault": args.fault}
    expected_errno = errno.ENOSPC
    result["expected_errno"] = expected_errno
    phase = "create"
    try:
        CLI_TEST.terminal([cli, "create", "--method", kind, str(vault)], [secret, secret])
        phase = "mount"
        CLI_TEST.terminal([cli, "mount", "--method", kind, str(vault), str(mountpoint)], [secret])
        phase = "commit-baseline"
        require(os.path.ismount(mountpoint), "Baseline requires an open vault")
        payload = b"committed-before-storage-fault\x00" * 256
        result["original_sha256"] = hashlib.sha256(payload).hexdigest()
        write_synced(mountpoint / "committed-file", payload)
        with closing(sqlite3.connect(mountpoint / "committed.sqlite")) as db:
            require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "SQLite WAL is unavailable")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, payload BLOB)")
            db.execute("INSERT INTO records VALUES (1, ?)", (payload,))
            db.commit()
        scratch = mountpoint / "scratch"
        scratch_payload = payload[:2048] if append else payload
        write_synced(scratch, scratch_payload)
        fsync(mountpoint / "committed.sqlite")
        fsync(mountpoint)
        phase = "fill-finite-backing"
        filler = backing / "owned-space-filler"
        with filler.open("xb", buffering=0) as stream:
            try:
                while stream.tell() <= size:
                    stream.write(b"\x00" * 65536)
                raise RuntimeError("Bounded backing writes did not reach a storage limit")
            except OSError as error:
                require(error.errno == expected_errno, "Backing filler returned an unexpected error")
                result["fill_errno"] = error.errno
        space = os.statvfs(backing)
        result["remaining_backing_bytes"] = space.f_bavail * space.f_frsize
        phase = "mounted-write-fault"
        require(os.path.ismount(mountpoint), "Fault requires an open vault")
        try:
            target = mountpoint / "uncommitted-file" if args.fault == "create" else scratch
            mode = {"create": "xb", "append": "ab"}[args.fault]
            operation = "open"
            with target.open(mode, buffering=0) as stream:
                operation = "write"
                pending = b"uncommitted" * 1024
                result["write_requested_bytes"] = len(pending)
                result["write_accepted_bytes"] = 0
                while pending:
                    written = stream.write(pending)
                    require(written > 0, "Mounted write made no progress")
                    result["write_accepted_bytes"] += written
                    pending = pending[written:]
                operation = "fsync"
                os.fsync(stream.fileno())
                result["fsync_acknowledged"] = True
                operation = "close"
            result["write_fault"] = "false-success"
        except OSError as error:
            result["write_errno"] = error.errno
            result["write_error_operation"] = operation
        if append:
            result["append_prefix_while_full"] = check_prefix(scratch, scratch_payload)
            phase = "close-while-full"
            full_close = subprocess.run([cli, "unmount", "--method", kind, str(vault)], capture_output=True, text=True, timeout=45)
            result["full_close_exit"] = full_close.returncode
            result["full_close_diagnostic"] = (full_close.stdout + full_close.stderr).replace(secret, "<redacted>")[-4096:]
        # Restore only this fixture's reserved space, before a graceful retry.
        filler.unlink()
        if append and not os.path.ismount(mountpoint):
            phase = "reopen-after-full-close"
            CLI_TEST.terminal([cli, "mount", "--method", kind, str(vault), str(mountpoint)], [secret])
        resumed = b"committed-after-releasing-space\x00" * 256
        phase = "commit-after-restoring-space"
        require(os.path.ismount(mountpoint), "Resumed write requires an open vault")
        write_synced(mountpoint / "resumed-file", resumed)
        with closing(sqlite3.connect((mountpoint / "committed.sqlite").as_uri() + "?mode=rw", uri=True)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("INSERT INTO records VALUES (2, ?)", (resumed,))
            db.commit()
        fsync(mountpoint / "committed.sqlite")
        fsync(mountpoint)
        phase = "close-after-restoring-space"
        close = subprocess.run([cli, "unmount", "--method", kind, str(vault)], capture_output=True, text=True, timeout=45)
        result["close_exit"] = close.returncode
        result["close_diagnostic"] = (close.stdout + close.stderr).replace(secret, "<redacted>")[-4096:]
        phase = "reopen-committed-baseline"
        CLI_TEST.terminal([cli, "mount", "--method", kind, str(vault), str(mountpoint)], [secret])
        require(os.path.ismount(mountpoint), "Recovery requires a reopened vault")
        if append:
            result["append_prefix_after_reopen"] = check_prefix(scratch, scratch_payload)
        committed = (mountpoint / "committed-file").read_bytes()
        result["committed_sha256"] = hashlib.sha256(committed).hexdigest()
        require(committed == payload, "Previously committed file changed")
        with closing(sqlite3.connect((mountpoint / "committed.sqlite").as_uri() + "?mode=rw", uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "SQLite integrity check failed")
            require(db.execute("SELECT payload FROM records WHERE id=1").fetchone() == (payload,),
                    "Original committed row changed")
            recovered = (mountpoint / "resumed-file").read_bytes()
            result["resumed_sha256"] = hashlib.sha256(recovered).hexdigest()
            require(recovered == resumed, "Resumed file changed after reopening")
            require(db.execute("SELECT payload FROM records WHERE id=2").fetchone() == (resumed,),
                    "Resumed committed row changed")
            result["resumed_commits_preserved"] = True
        result["committed_baseline_preserved"] = True
        phase = "final-close"
        CLI_TEST.terminal([cli, "unmount", "--method", kind, str(vault)])
        require(not os.path.ismount(mountpoint), "Vault remained mounted after final close")
        require(PACKAGE.verified_package(prefix, args.commit) == manifest, "Installed package changed")
        phase = "verify-full-storage-result"
        failed_close = append and result["full_close_exit"] != 0
        if failed_close:
            require("backend close failed" in result["full_close_diagnostic"], "Close failure must be explicit")
            registry = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True) / ".lurker/run/folders"
            for record in registry.glob("*session-*/session.json"):
                require(json.loads(record.read_text())["source"] != str(vault), "Closed runtime remains")
            result["runtime_removed"] = True
            result["outcome"] = "unclean-exit-reported-and-previous-commits-preserved"
        if append:
            require(result["append_prefix_after_reopen"]["matches"],
                    "Committed prefix unavailable or changed after reopen")
        require(result.get("write_errno") == expected_errno,
                "Mounted write must report the real full-storage errno")
        require(result["close_exit"] == 0, "Backend did not recover a clean close after restoring space")
        if not failed_close:
            result["outcome"] = "storage-error-returned-and-clean-close-recovered"
        result["status"] = "passed"
    except Exception as error:
        result.update(status="failed", failed_stage=phase, error=str(error).replace(secret, "<redacted>")[:4096])
    with (root / "result.json").open("x") as report:
        json.dump(result, report, indent=2)
        report.write("\n")
    print(json.dumps(result), flush=True)
    return result["status"] != "passed"


if __name__ == "__main__":
    raise SystemExit(main())
