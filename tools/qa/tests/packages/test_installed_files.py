import hashlib
import os
from pathlib import Path
import resource
import tempfile
import unittest

from lurker_lab.suites.packages.installed_files import observe_files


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

    def test_many_sibling_directories_fit_a_small_descriptor_limit(self):
        for index in range(96):
            name = f"usr/lib/lurker/licenses/dependency-{index}/LICENSE"
            path = self.root / name
            path.parent.mkdir(parents=True)
            data = b"license fixture"
            path.write_bytes(data)
            path.chmod(0o644)
            self.expected[name] = {"sha256": hashlib.sha256(data).hexdigest(), "executable": False}
        before = resource.getrlimit(resource.RLIMIT_NOFILE)
        soft = 32 if before[0] == resource.RLIM_INFINITY else min(32, before[0])
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, before[1]))
        try:
            result = observe_files(self.expected, self.root)
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, before)
        self.assertTrue(result["bytes_match"], result)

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


class BsdInstalledInventoryTests(unittest.TestCase):
    def test_openbsd_requires_native_readonly_payload_modes_without_relaxing_other_layouts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, expected = Path(temporary), {}
            for name, executable in (("usr/local/bin/lurker", True), ("usr/local/share/lurker/manifest.json", False)):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                data = b'native OpenBSD installed inventory fixture'
                path.write_bytes(data)
                path.chmod(0o555 if executable else 0o444)
                expected[name] = {"sha256": hashlib.sha256(data).hexdigest(), "executable": executable}
            self.assertTrue(observe_files(expected, root, 'openbsd')['bytes_match'])
            self.assertTrue(set(expected) <= set(observe_files(expected, root, 'pkg')['unsafe']))
            (root/'usr/local/bin/lurker').chmod(0o755)
            self.assertIn('usr/local/bin/lurker', observe_files(expected, root, 'openbsd')['unsafe'])

    def test_native_prefixes_observe_bytes_and_reject_unexpected_private_directories(self):
        for layout, prefix in (("pkg", "usr/local/"), ("netbsd", "usr/pkg/")):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                data = b"native BSD inventory fixture"
                paths = [prefix + "bin/lurker", prefix + "libexec/lurker/backend", prefix + "share/lurker/manifest.json"]
                expected = {}
                for name in paths:
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    path.chmod(0o755)
                    expected[name] = {"sha256": hashlib.sha256(data).hexdigest(), "executable": True}
                self.assertTrue(observe_files(expected, root, layout)["bytes_match"])
                extra = root / (prefix + "libexec/lurker/unexpected")
                extra.mkdir()
                result = observe_files(expected, root, layout)
                self.assertFalse(result["bytes_match"])
                self.assertEqual(result["unexpected"], [prefix + "libexec/lurker/unexpected"])
                with self.assertRaisesRegex(ValueError, "unrelated system path"):
                    observe_files(expected, root)

    def test_layout_cannot_be_an_arbitrary_installation_prefix(self):
        with self.assertRaisesRegex(ValueError, "unknown installed package layout"):
            observe_files({}, layout="/etc")
