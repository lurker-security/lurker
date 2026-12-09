import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.netbsd_cgd_parameters import read_cgd_sidecar
from lurker_lab.suites.netbsd_recovery_case import withhold_netbsd_sidecar
from lurker_lab.suites.storage_source_digest import storage_fixture_image_hash
from lurker_lab.suites.netbsd_recovery_recipe import SIDECAR_CHECKS, netbsd_recovery_recipe
from test_netbsd_cgd_parameters import SIDE_CAR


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
