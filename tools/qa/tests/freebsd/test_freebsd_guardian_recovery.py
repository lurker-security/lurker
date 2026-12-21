"""No test here starts a CLI or changes a mount."""

import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.freebsd.freebsd_preferences_recovery import completion, release_backing

from lurker_lab.suites.freebsd.freebsd_guardian_recovery import recovery_program


class LateCreateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.result = dict(log=str(self.root / "observed.log"), guardian=dict(pid=2), process=dict(pid=3), ended="01")
        self.end = dict(schema=1, ended="02", process=self.result["process"], exit=0)
        self.request = dict(terminal=self.result)
        self.probe = self.enterContext(patch("os.kill", side_effect=ProcessLookupError))
        self.path = self.root / "eventual.json"
        atomic_json(self.path, self.end)

    def test_requires_the_same_successful_process_after_the_deadline(self):
        self.assertEqual(completion(self.request), self.end)
        for change in (dict(ended="00"), dict(process=dict(pid=4)), dict(exit=1)):
            atomic_json(self.path, self.end | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                completion(self.request)

    def test_a_live_pid_blocks_release(self):
        self.probe.side_effect = None
        with self.assertRaisesRegex(ValueError, "still has a process"):
            completion(self.request)
        self.probe.assert_called_once_with(2, 0)

    def test_backing_must_match_before_retirement(self):
        target = SimpleNamespace(owner={}, output=self.root)
        claim = self.request | dict(prepared={"original": True}, transaction="original")
        proof = dict(transaction="original", status="retired", release=dict(kernel_mds=0, process_references=0))
        with patch("lurker_lab.suites.freebsd.freebsd_preferences_recovery.run") as run:
            run.side_effect = [self.end, {}]
            with self.assertRaisesRegex(ValueError, "backing changed"):
                release_backing(target, "python", claim)
            self.assertEqual(run.call_count, 2)
            run.side_effect = [self.end, claim["prepared"], proof, self.end, proof]
            release_backing(target, "python", claim)
            release_backing(target, "python", claim)
        self.assertEqual(json.loads((self.root / "retired-backing.json").read_bytes()), proof)


class GuardianRecoveryTests(unittest.TestCase):
    def setUp(self):
        program = recovery_program()
        self.assertLess(len(program.encode()), 128 * 1024)
        source = program.replace("packet=sys.stdin.buffer.read(16385)", "packet=b''").rsplit("\nprint(", 1)[0]
        self.scope = scope = {}
        original_umask = os.umask(0o077)
        try:
            exec(source, scope)
        finally:
            os.umask(original_umask)
        self.assertIn("close_volume", scope["observer"])
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.claim = dict(transaction="1" * 32, owner={"uid": self.root.stat().st_uid}, backend="geli",
                          filesystem="btrfs", cli_sha256="a" * 64, guardian_sha256="a" * 64)
        self.directory = self.root / self.claim["transaction"]
        self.directory.mkdir()
        self.source = self.directory / "scratch/work/lurker-fs-cli-aaaaaaaa/vault.img"
        self.source.parent.mkdir(parents=True)
        self.source.touch(mode=0o600)
        self.target = self.directory / "scratch/mount"
        self.target.mkdir()
        (self.directory / "claim.json").write_text(json.dumps(self.claim))
        self.close = Mock(return_value={"session": "original"})
        scope.update(FIXTURE_ROOT=str(self.root), root_path=lambda p, **kw: Path(p),
                     guard_owner=Mock(), GUARDIAN=str(self.source), guardian_file_request=Mock(),
                     hash_file=Mock(return_value=self.claim["cli_sha256"]),
                     guardian_refs_absent=Mock(return_value=True), save_record=Mock(),
                     observer={"close_volume": self.close})
        self.mounted = self.enterContext(patch("os.path.ismount", return_value=True))

    def recover(self, **fields):
        return self.scope["reconcile"](self.claim | dict(action="close") | fields)

    def test_only_the_original_file_can_close(self):
        self.assertEqual(self.recover(), {"session": "original"})
        self.close.assert_called_once_with(self.source, self.target, "geli", "btrfs", self.claim["owner"]["uid"])
        self.scope["save_record"].assert_called_once()

    def test_must_recheck_references_before_release(self):
        self.scope["guardian_refs_absent"].return_value = False
        with self.assertRaises(ValueError):
            self.recover()
        self.scope["save_record"].assert_not_called()

    def test_foreign_or_changed_files_have_no_authority(self):
        for change in (dict(cli_sha256="f" * 64), dict(backend="veracrypt"), dict(transaction="../other")):
            with self.assertRaises(ValueError):
                self.recover(**change)
        self.mounted.return_value = False
        with self.assertRaises(ValueError):
            self.recover()
        self.mounted.return_value = True
        self.source.chmod(0o644)
        with self.assertRaises(ValueError):
            self.recover()
        self.close.assert_not_called()
        self.scope["save_record"].assert_not_called()
