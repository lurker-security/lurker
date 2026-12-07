import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.installed_files import observe_files


class InstalledInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / "usr/lib/lurker/bin/lurker"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"native inventory fixture")
        self.binary.chmod(0o755)
        self.launcher = self.root / "usr/bin/lurker"
        self.launcher.parent.mkdir(parents=True)
        self.launcher.symlink_to("../lib/lurker/bin/lurker")
        self.expected = {"usr/lib/lurker/bin/lurker": {"sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(), "executable": True},
                         "usr/bin/lurker": {"symlink": "../lib/lurker/bin/lurker"}}

    def test_exact_bytes_and_symlinks_are_independent_from_package_registration(self):
        result = observe_files(self.expected, self.root)
        self.assertTrue(result["bytes_match"])
        if os.getuid() != 0:
            self.assertFalse(result["admin_owned"])
        self.binary.write_bytes(b"changed")
        result = observe_files(self.expected, self.root)
        self.assertFalse(result["bytes_match"])
        self.assertEqual(result["changed"], ["usr/lib/lurker/bin/lurker"])

    def test_private_directory_link_is_not_followed(self):
        actual = self.binary.parent.with_name("saved")
        self.binary.parent.rename(actual)
        self.binary.parent.symlink_to(actual)
        result = observe_files(self.expected, self.root)
        self.assertFalse(result["bytes_match"])
        self.assertIn("usr/lib/lurker/bin", result["unsafe"])
        self.assertIn("usr/lib/lurker/bin/lurker", result["missing"])

    def test_unexpected_private_files_and_empty_directories_are_reported(self):
        (self.binary.parent / "foreign-directory").mkdir()
        (self.binary.parent / "foreign-file").write_bytes(b"extra")
        result = observe_files(self.expected, self.root)
        self.assertFalse(result["bytes_match"])
        self.assertEqual(result["unexpected"], ["usr/lib/lurker/bin/foreign-directory", "usr/lib/lurker/bin/foreign-file"])

    def test_hardlinked_bytes_and_writable_mode_do_not_satisfy_installation(self):
        self.binary.chmod(0o777)
        self.assertIn("usr/lib/lurker/bin/lurker", observe_files(self.expected, self.root)["unsafe"])
        os.link(self.binary, self.root / "alias")
        self.assertIn("usr/lib/lurker/bin/lurker", observe_files(self.expected, self.root)["changed"])

    def test_foreign_system_paths_and_boolean_impostors_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unrelated"):
            observe_files({"etc/unrelated": self.expected["usr/lib/lurker/bin/lurker"]}, self.root)
        self.expected["usr/lib/lurker/bin/lurker"]["executable"] = 1
        with self.assertRaisesRegex(ValueError, "invalid installed regular"):
            observe_files(self.expected, self.root)
