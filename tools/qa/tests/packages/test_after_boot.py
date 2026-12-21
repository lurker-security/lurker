"""The separate recovery entry point cannot prepare, install or cycle packages."""

from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
import os
import unittest

from lurker_lab.suites.packages import after_boot


class AfterBootTests(unittest.TestCase):
    def test_recovery_excludes_other_actions_and_the_original_boot(self):
        mutate = Mock()
        request = dict(action="restore", lock={"boot": "first"})
        packet = dict(boot="second", release=os.uname().release, request=request)
        for action in ("prepare", "install", "remove", "reinstall", ""):
            with self.assertRaises(ValueError):
                after_boot.recovery_action(mutate, packet | {"request": request | {"action": action}})
        for change in (dict(boot="first"), dict(boot=None), dict(release="other"), dict(extra=True)):
            with self.assertRaises(ValueError):
                after_boot.recovery_action(mutate, packet | change)
        mutate.assert_not_called()
        after_boot.recovery_action(mutate, packet)
        mutate.assert_called_once_with(request, recovery_boot="second")

    def test_native_entry_points_are_self_contained_and_reject_user_interpreters(self):
        for host in ("debian", "ubuntu", "gentoo", "openbsd", "dragonflybsd", "macos"):
            program = after_boot.recovery_program(host)
            compile(program, host, "exec")
            self.assertNotIn("import lurker_lab", program)
            self.assertNotIn("from lurker_lab", program)
            with self.assertRaises(ValueError):
                after_boot.native_python(host, "/tmp/python3.14")

    def test_transaction_and_artifact_proofs_are_required(self):
        with TemporaryDirectory() as temp:
            target = SimpleNamespace(owner={"boot": "first"}, output=Path(temp),
                                     identity=SimpleNamespace(host_id="debian", release="test", boot="second"))
            package = dict(sha256="a" * 64, files={}, version="1", native=dict(architecture="amd64"))
            proof = dict(action="restore", exit=0, transaction="owned", initial_restored=True)
            args = target, "/usr/bin/python3", "owned", package
            with patch.object(after_boot, "run") as run:
                for change in (dict(exit=1), dict(transaction="other"), dict(initial_restored=False),
                               dict(candidate_processes=[10]), dict(sha256="b" * 64), dict(action="install")):
                    run.return_value = proof | change
                    with self.assertRaises(ValueError):
                        after_boot.after_boot_action(*args, "restore")
                self.assertFalse((target.output / "restoration.json").exists())
                run.return_value = proof
                self.assertEqual(after_boot.after_boot_action(*args, "restore"), proof)
                self.assertTrue((target.output / "restoration.json").exists())
                self.assertEqual(run.call_args.args[3]["boot"], "second")
