"""Test the OpenBSD reader assertions with private files and simulated CLI results."""

import errno
import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("openbsd_filesystem_imports", SCRIPTS / "test-openbsd-filesystem-imports.py")
IMPORTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTS)


class OpenBSDImportAssertions(unittest.TestCase):
    def test_missing_native_reader_blocks_before_any_fixture_allocation(self):
        args = ["imports", "--binary", "/binary", "--backend", "/backend", "--root", "/test",
                "--commit", "a" * 40, "--filesystem", "apfs", "--raw-image", "/seed.img",
                "--seed-sha256", "a" * 64]
        with mock.patch.object(sys, "argv", args), mock.patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
             mock.patch.object(IMPORTS.platform, "system", return_value="OpenBSD"), \
             mock.patch.object(IMPORTS.os, "geteuid", return_value=0), \
             mock.patch.object(IMPORTS.Path, "is_file", return_value=False), \
             mock.patch.object(IMPORTS.tempfile, "mkdtemp") as allocate:
            self.assertEqual(IMPORTS.main(), 2)
            self.assertIn('"missing_native_reader": "/usr/local/bin/fsapfsmount"', out.getvalue())
            allocate.assert_not_called()

    def test_seed_rejects_changed_or_symlinked_input(self):
        with tempfile.TemporaryDirectory() as root:
            seed = Path(root) / "seed.img"
            content = b"frozen native filesystem seed"
            seed.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            self.assertEqual(IMPORTS.verify_seed(seed, digest), {"bytes": len(content), "sha256": digest})
            link = Path(root) / "seed-link.img"
            link.symlink_to(seed)
            with self.assertRaisesRegex(ValueError, "regular file"):
                IMPORTS.verify_seed(link, digest)
            seed.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "frozen SHA-256"):
                IMPORTS.verify_seed(seed, digest)

    def test_reader_requires_a_refused_write(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            with mock.patch.object(IMPORTS.os, "open", side_effect=OSError(errno.EROFS, "read-only")):
                self.assertEqual(IMPORTS.refused_write(directory), "EROFS")
            with mock.patch.object(IMPORTS.os, "open", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError) as error:
                    IMPORTS.refused_write(directory)
                self.assertEqual(error.exception.errno, errno.ENOSPC)
            with self.assertRaisesRegex(RuntimeError, "accepted a new file"):
                IMPORTS.refused_write(directory)

    def test_create_rejection_requires_a_policy_diagnostic_and_no_target(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for diagnostic, publish in [("imports are read-only.", False), ("command not found", False),
                                        ("imports are read-only.", True)]:
                with self.subTest(diagnostic=diagnostic, publish=publish):
                    def reject_create(argv, password, timeout, log):
                        self.assertIn("--filesystem", argv)
                        self.assertIn("xfs", argv)
                        self.assertNotIn(password, argv)
                        log.write_text(diagnostic)
                        if publish:
                            Path(argv[-2]).symlink_to(directory / "missing")
                        return {"exit_code": 1, "timed_out": False}

                    with mock.patch.object(IMPORTS.payload, "terminal", side_effect=reject_create):
                        if diagnostic.startswith("imports") and not publish:
                            result = IMPORTS.refused_create(Path("/usr/local/bin/lurker"), "xfs", directory, "secret")
                            self.assertTrue(result["target_absent"])
                        else:
                            with self.assertRaisesRegex(RuntimeError, "without publishing a target"):
                                IMPORTS.refused_create(Path("/usr/local/bin/lurker"), "xfs", directory, "secret")


if __name__ == "__main__":
    unittest.main()
