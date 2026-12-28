from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.packages import read_release, verify_package
from release_fixture import release


class NativePackageTests(unittest.TestCase):
    def test_repeated_reads_leave_original_in_place_and_recheck_bytes(self):
        root = release(Path(self.enterContext(tempfile.TemporaryDirectory())), ["debian"])
        assignments, _ = read_release(root, ["debian"])
        record = assignments["debian"]
        path = root / record["path"]
        original = path.stat()
        for _ in range(2):
            verify_package(root, "debian", record)
            self.assertEqual(path.stat().st_ino, original.st_ino)
        path.write_bytes(b"broken")
        with self.assertRaises(ValueError):
            verify_package(root, "debian", record)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            verify_package(root, "debian", record)
