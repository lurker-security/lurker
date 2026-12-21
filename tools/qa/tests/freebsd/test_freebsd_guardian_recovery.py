"""No test here starts a CLI or changes a mount."""

import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.freebsd.freebsd_guardian_recovery import recovery_program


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
