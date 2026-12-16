import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.suites.bundles import load_json, publish_manifest, verify_bundle


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "logs").mkdir()
        (self.root / "logs/output.txt").write_text("native observation\n")
        self.arguments = (self.root, "round-id", "debian", "a" * 64)

    def test_repeat_publication_is_identical_and_all_bytes_are_checked(self):
        first = publish_manifest(*self.arguments)
        second = publish_manifest(*self.arguments)
        self.assertEqual(first.manifest_sha256, second.manifest_sha256)
        self.assertEqual(first.read("logs/output.txt"), b"native observation\n")
        verify_bundle(*self.arguments, first.manifest_sha256)
        (self.root / "logs/output.txt").write_text("changed bytes\n")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            first.read("logs/output.txt")
        with self.assertRaises(ValueError):
            verify_bundle(*self.arguments)

    def test_unlisted_missing_and_unsafe_paths_are_rejected(self):
        publish_manifest(*self.arguments)
        (self.root / "unexpected.txt").write_text("extra")
        with self.assertRaisesRegex(ValueError, "every published"):
            verify_bundle(*self.arguments)
        (self.root / "unexpected.txt").unlink()
        saved = read_json(self.root / "manifest.json")
        (self.root / "logs/output.txt").unlink()
        with self.assertRaisesRegex(ValueError, "every published"):
            verify_bundle(*self.arguments)
        for path in ("../outside", "/outside.log", "https://example.invalid/external.log"):
            with self.subTest(path=path):
                saved["files"][0]["path"] = path
                atomic_json(self.root / "manifest.json", saved)
                with self.assertRaisesRegex(ValueError, "unsafe evidence path"):
                    verify_bundle(*self.arguments)

    def test_manifest_entry_replaced_by_a_symlink_is_rejected(self):
        publish_manifest(*self.arguments)
        path = self.root / "logs/output.txt"
        with tempfile.TemporaryDirectory() as directory:
            outside = Path(directory) / "outside.txt"
            path.rename(outside)
            path.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "link or special file"):
                verify_bundle(*self.arguments)

    def test_symbolic_hard_links_and_special_files_are_rejected(self):
        for kind in ("symlink", "hardlink", "fifo"):
            target = self.root / "forbidden"
            if kind == "symlink":
                target.symlink_to(self.root / "logs")
            elif kind == "hardlink":
                os.link(self.root / "logs/output.txt", target)
            else:
                os.mkfifo(target)
            try:
                with self.subTest(kind=kind), self.assertRaises((ValueError, OSError)):
                    publish_manifest(*self.arguments)
            finally:
                target.unlink()

    def test_changed_parent_cannot_redirect_a_verified_read(self):
        bundle = publish_manifest(*self.arguments)
        (self.root / "logs").rename(self.root / "saved")
        (self.root / "logs").symlink_to(self.root / "saved", target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            bundle.read("logs/output.txt")

    def test_manifest_identity_digest_and_duplicate_entries(self):
        bundle = publish_manifest(*self.arguments)
        with self.assertRaisesRegex(ValueError, "snapshot digest"):
            verify_bundle(*self.arguments, "0" * 64)
        value = read_json(self.root / "manifest.json")
        value["files"].append(dict(value["files"][0]))
        atomic_json(self.root / "manifest.json", value)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify_bundle(*self.arguments)
        value["host"] = "ubuntu"
        atomic_json(self.root / "manifest.json", value)
        with self.assertRaisesRegex(ValueError, "assigned host"):
            verify_bundle(*self.arguments)

    def test_strict_json_rejects_duplicate_keys_constants_and_other_encodings(self):
        for data in (b'{"a":1,"a":2}', b'{"a":NaN}', '{"a":1}'.encode("utf-16"), b'\xef\xbb\xbf{}'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                load_json(data)


if __name__ == "__main__":
    unittest.main()
