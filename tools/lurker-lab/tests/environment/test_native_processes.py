import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.environment.native_processes import freebsd_executable_users, linux_executable_users


class NativeProcessTests(unittest.TestCase):
    def test_freebsd_detects_hardlinks_and_unknown_running_driver_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, alias = root / "driver", root / "alias"
            target.write_bytes(b"ELF")
            os.link(target, alias)
            data = {"procstat": {"binary": {
                "0": {"process_id": 0, "command": "kernel", "pathname": "-"},
                "17": {"process_id": 17, "command": "renamed", "pathname": str(alias)},
                "19": {"process_id": 19, "command": "lklfuse-host-guardi", "pathname": "-"},
            }}}
            info = target.stat()
            self.assertEqual(freebsd_executable_users(data, (info.st_dev, info.st_ino), "lklfuse"), [17, 19])
            data["procstat"]["binary"]["17"]["pathname"] = "relative"
            with self.assertRaisesRegex(ValueError, "absolute"):
                freebsd_executable_users(data, (info.st_dev, info.st_ino), "lklfuse")

    def test_linux_requires_inventory_and_finds_the_same_executable_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "driver"
            target.write_bytes(b"ELF")
            process = root / "123"
            process.mkdir()
            (process / "exe").symlink_to(target)
            info = target.stat()
            self.assertEqual(linux_executable_users((info.st_dev, info.st_ino), "lklfuse", root), [123])
            (process / "exe").unlink()
            with self.assertRaisesRegex(ValueError, "empty"):
                linux_executable_users((info.st_dev, info.st_ino), "lklfuse", root)


if __name__ == "__main__":
    unittest.main()
