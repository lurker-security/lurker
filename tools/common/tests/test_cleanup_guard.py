"""Exercise cleanup decisions on an isolated tree with synthetic mount tables."""

import fcntl
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.retention import remove_tree


spec = importlib.util.spec_from_file_location("cleanup_guard", Path(__file__).resolve().parents[2] / "check-cleanup.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def put(path, **record):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record))


class CleanupGuardTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "srv/build/lurker"
        self.lab = self.base / "protected/lab"
        self.work = self.base / "workspace"
        self.round = self.work / "test/rounds/test-1"
        for path in (self.lab, self.work):
            path.mkdir(parents=True, mode=0o700)
        self.enterContext(patch.object(guard.pwd, "getpwuid")).return_value.pw_dir = "/example"

    def blocked(self, *mounts):
        with self.assertRaises((ValueError, OSError)):
            guard.check(self.base, mounts)

    def test_retention_has_no_authority_to_delete_the_tree(self):
        for path in (self.base, self.lab.parent, self.lab, self.work):
            with self.assertRaisesRegex(ValueError, "full lab"):
                remove_tree(path)
            self.assertTrue(path.is_dir())
        self.round.mkdir(parents=True, mode=0o700)
        remove_tree(self.round)
        self.assertFalse(self.round.exists())

    def test_native_mount_tables_and_external_fuse_target(self):
        with patch.object(guard.sys, "platform", "linux"), patch.object(Path, "read_text", return_value=r"21 4 0:5 / /data\040base rw - fuse /dev/example rw"):
            self.assertEqual(guard.mount_points(), [Path("/data base")])
        with patch.object(guard.sys, "platform", "openbsd"), patch.object(guard.subprocess, "check_output") as read:
            read.return_value = "test on /one type ffs (local)\ntest on /two words (apfs, local)\n"
            self.assertEqual(guard.mount_points(), [Path("/one"), Path("/two words")])
            read.return_value = "unknown"
            with self.assertRaises(ValueError):
                guard.mount_points()
        self.blocked(self.round / "mnt")
        self.blocked(Path("/example/.lurker-test/case"))
        guard.check(self.base, [Path("/"), self.base.parent / "lurker-elsewhere"])

    def test_active_locks_and_package_claim(self):
        (self.lab / "active").mkdir()
        self.blocked()
        (self.lab / "active").rmdir()
        with (self.work / ".collector.lock").open("wb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            self.blocked()
        guard.check(self.base, [])
        put(self.work / "packages/build/.using-test-1")
        self.blocked()

    def test_managed_and_direct_build_locks(self):
        for directory in ("product-builds", "lurker/build-unix"):
            lock = self.work / "cache" / directory / "Linux-x86_64/build.lock"
            lock.mkdir(parents=True)
            self.blocked()
            lock.rmdir()
            guard.check(self.base, [])

    def test_regular_terminal_abort_and_recovery(self):
        launch = self.round / "launch/debian"
        state = launch / "state.json"
        put(launch / "owner.json")
        self.blocked()
        put(state, status="aborted", lock_retained=False)
        guard.check(self.base, [])
        put(state, status="terminal", result=dict(lock_retained=False))
        guard.check(self.base, [])
        put(state, status="terminal", result=dict(lock_retained=True))
        self.blocked()
        journal = self.round / "recovery/debian"
        proof = dict(schema=1, round=self.round.name, host="debian", transaction="b"*32, manifest_sha256="c"*64)
        put(journal / "proof.json", **proof)
        self.blocked()
        put(journal / "released.json", **proof, released=True)
        guard.check(self.base, [])
        put(journal / "proof.json", **(proof | {"host": "other"}))
        self.blocked()

    def test_unreleased_grant_and_unsafe_records(self):
        case = self.round / "cases" / ("a"*64)
        grant = case / "resources.json"
        put(grant, phase="closed", pending=[])
        guard.check(self.base, [])
        put(grant, phase="retained", pending=[])
        self.blocked()
        put(case / "resources-released.json", sha256=hashlib.sha256(grant.read_bytes()).hexdigest(), released=True)
        guard.check(self.base, [])
        put(grant, phase="active", pending=["mount"])
        self.blocked()
        grant.unlink()
        grant.symlink_to(case / "resources-released.json")
        self.blocked()

    def test_package_and_fixture_records(self):
        journal = self.lab / "fixture/abc/journal"
        put(journal / "state.json", status="closed", pending_action=None)
        self.blocked()
        put(journal / "state.json", status="retired", pending_action=None)
        guard.check(self.base, [])
        state = self.lab / "rpm-transactions/test/state.json"
        put(state, stage="installed", pending=None)
        self.blocked()
        put(state, stage="restored", pending="probe")
        self.blocked()
        put(state, stage="restored", pending=None)
        guard.check(self.base, [])
        transaction = self.lab / "deb-transactions/test"
        put(transaction / "install.intent.json")
        self.blocked()
        put(transaction / "restore.result.json", initial_restored=True, exit=0, transaction="test", action="restore")
        guard.check(self.base, [])
