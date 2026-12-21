"""Only a closed image inside the original private fixture can be retired."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd import interrupted_fixture as recovery
from lurker_lab.common.records import atomic_json, load_json


class InterruptedFixtureTests(unittest.TestCase):
    def test_no_create_or_open_operation_in_the_recovery_program(self):
        for host in ("dragonflybsd", "openbsd"):
            source = recovery.retirement_program(host)
            compile(source, host, "exec")
            self.assertNotIn("def openbsd_fixture_operation", source)
            self.assertNotIn("def dragonfly_fixture_operation", source)
            self.assertLess(len(source.encode()), 65536 if host == "openbsd" else 81920)

    def test_verify_the_owner_private_path_and_native_release_before_unlink(self):
        temp = Path(self.enterContext(TemporaryDirectory()))
        transaction = "a" * 32
        root = temp / transaction
        journal, source, mount = root / "journal", root / "source", root / "mnt"
        for path in (source, mount, journal):
            path.mkdir(parents=True)
        (journal / "guard").touch()
        image = source / "image"
        image.write_bytes(b"private")
        lock = dict(host_id="openbsd", boot="old", token="first")
        packet = dict(lock=lock, transaction=transaction, boot="current", release=os.uname().release)
        claim = dict(scope="test", lock=lock, transaction=transaction, source_parent=str(source), source=None,
                     mountpoint=str(mount), image=str(image))
        atomic_json(journal / "claim.json", claim)
        atomic_json(journal / "state.json", dict(status="prepared"))
        native = Mock(side_effect=ValueError("active vnode"))
        image_check = Mock(return_value={"inode": image.stat().st_ino})
        hooks = dict(OPENBSD_FIXTURE_BASE=temp, OPENBSD_FIXTURE_SCOPE="test", load_json=load_json,
                     openbsd_fixture_directories=Mock(), openbsd_fixture_queries=Mock(), openbsd_crypto_released=native,
                     guard_owner=Mock(), boot_identity=lambda: "current", root_path=lambda path, *a, **k: path,
                     openbsd_fixture_image=image_check, save_record=atomic_json)
        with patch.dict(vars(recovery), hooks):
            for change in (dict(boot="old"), dict(boot="other"), dict(transaction="../other"),
                           dict(lock=lock | {"token": "other"})):
                with self.assertRaises(ValueError):
                    recovery.retire_interrupted(packet | change)
            native.assert_not_called()
            with self.assertRaisesRegex(ValueError, "active vnode"):
                recovery.retire_interrupted(packet)
            self.assertTrue(image.exists())
            self.assertEqual(native.call_args.args[0]["source"]["inode"], image.stat().st_ino)
            native.side_effect = None
            native.return_value = {"process_references": 0}
            image_check.side_effect = [{"inode": 1}, {"inode": 2}]
            with self.assertRaisesRegex(ValueError, "image changed"):
                recovery.retire_interrupted(packet)
            self.assertTrue(image.exists())
            image_check.side_effect = None
            for _ in range(2):
                self.assertTrue(recovery.retire_interrupted(packet)["retired"])
            self.assertFalse(source.exists())
            self.assertFalse(mount.exists())
            self.assertEqual(json.loads((journal / "state.json").read_bytes())["status"], "retired")
