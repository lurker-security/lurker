import errno
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.netbsd.netbsd_cgd_parameters import read_cgd_sidecar
from lurker_lab.suites.netbsd.netbsd_recovery_case import netbsd_missing_sidecar, withhold_netbsd_sidecar
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash
from lurker_lab.suites.netbsd.netbsd_recovery_recipe import SIDECAR_CHECKS, netbsd_recovery_recipe
from netbsd.test_netbsd_cgd_parameters import SIDE_CAR


class NetBSDRecoveryCaseTests(unittest.TestCase):
    def test_recipe_runs_between_first_close_and_reopen_and_keeps_five_payload_hashes(self):
        recipe = netbsd_recovery_recipe("netbsd")
        names = [item["id"] for item in recipe["assertions"]]
        offset = names.index("close-write-native-resources-released") + 1
        self.assertEqual(tuple(names[offset:offset + len(SIDECAR_CHECKS)]), SIDECAR_CHECKS)
        self.assertEqual(names[offset + len(SIDECAR_CHECKS)], "open-append-installed-source-match")
        self.assertEqual(len([name for name in names if name.startswith("payload-verify-verify-")]) - 1, 5)
        self.assertEqual(recipe["key"].split("/")[:2], ["netbsd", "N01"])
        with self.assertRaises(ValueError):
            netbsd_recovery_recipe("openbsd")

    @unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
    def test_withheld_sidecar_returns_to_its_original_name_and_keeps_its_inode(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image, sidecar = root / "image", root / "image.cgdparams"
            image.write_bytes(b"fixture bytes")
            sidecar.write_bytes(SIDE_CAR)
            sidecar.chmod(0o600)
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                selected = read_cgd_sidecar(directory, "image", os.getuid(), os.getgid())

                def refuse():
                    self.assertFalse(sidecar.exists())
                    self.assertEqual((root / "image-withheld.cgdparams").stat().st_ino, selected["inode"])
                    raise RuntimeError("simulated command interruption")

                with self.assertRaisesRegex(RuntimeError, "interruption"):
                    withhold_netbsd_sidecar(directory, selected, refuse)
                self.assertEqual(read_cgd_sidecar(directory, "image", os.getuid(), os.getgid()), selected)
                self.assertEqual(storage_fixture_image_hash(directory, storage_source_record(image.stat())),
                                 hashlib.sha256(b"fixture bytes").hexdigest())
            finally:
                os.close(directory)

    @unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
    def test_closed_observation_runs_after_the_case_releases_its_source_descriptor(self):
        for code in (1, 0, 101, 127, -11):
            with self.subTest(exit_code=code):
                self.check_refusal(code)

    def check_refusal(self, code):
        recipe = netbsd_recovery_recipe("netbsd")
        offset = next(i for i, item in enumerate(recipe["assertions"]) if item["id"] == SIDECAR_CHECKS[0])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            image, sidecar = root / "image", root / "image.cgdparams"
            image.write_bytes(b"fixture bytes")
            sidecar.write_bytes(SIDE_CAR)
            sidecar.chmod(0o600)
            descriptor = open_mount_directory(str(root))
            try:
                original = read_cgd_sidecar(descriptor, "image", os.getuid(), os.getgid())
            finally:
                os.close(descriptor)

            terminal = {"status": "completed", "exit": code, "protocol_valid": True,
                        "diagnostics": {"cgd-parameters-missing": True}}
            case = SimpleNamespace(recipe=recipe, status="PASS", retained=[], steps=[None] * offset, work=root, guard=Mock(),
                                   add_evidence=Mock(), check=Mock(), private_terminal_operation=Mock(return_value=terminal))
            opened = []

            def open_source(value):
                result = open_mount_directory(value)
                opened.append(result)
                return result

            def verify_closed(action):
                self.assertEqual(action, "verify-closed")
                self.assertEqual(len(opened), 1)
                with self.assertRaises(OSError) as closed:
                    os.fstat(opened[0])
                self.assertEqual(closed.exception.errno, errno.EBADF)
                return {"state": {"status": "closed", "next_phase": 1}}

            claim = {"source_parent": str(root), "source_parent_identity": mount_root_metadata(root.stat()),
                     "image": str(image), "profile": {"sidecar": original}, "source": storage_source_record(image.stat()),
                     "mountpoint": "/fixture/mnt"}
            fixture = SimpleNamespace(case=case, claim=claim, state={"status": "closed", "next_phase": 1}, uncertain=False,
                                      environment={}, inputs={}, call=Mock(side_effect=verify_closed))
            frontend = SimpleNamespace(last_dispatched="close-write", state={}, command_argv=Mock(return_value=[]))
            module = "lurker_lab.suites.netbsd.netbsd_recovery_case."
            with (patch(module + "open_mount_directory", side_effect=open_source),
                  patch(module + "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True})):
                netbsd_missing_sidecar(case, frontend, fixture, b"fixed-control-passphrase")
            fixture.call.assert_called_once_with("verify-closed")
            refusal, = (call for call in case.check.call_args_list if call.args[0] == SIDECAR_CHECKS[1])
            self.assertIs(refusal.args[1], code == 1)
            self.assertEqual(refusal.kwargs["exit_value"], code)
            case.check.assert_any_call(SIDECAR_CHECKS[3], True)
            self.assertFalse(fixture.uncertain)
