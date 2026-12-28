import os
import tempfile
import unittest
from pathlib import Path

from lurker_env.environment.native_processes import (
    freebsd_executable_users,
    linux_executable_users,
    netbsd_library_mappings,
)


class NativeProcessTests(unittest.TestCase):
    def test_netbsd_finds_native_or_renamed_library_mappings_and_rejects_unknown_inventory(self):
        rows = ["1000-2000 r-xp 0 a8:01 17 /usr/lib/librefuse.so.2.0",
                "3000-4000 r--p 0 a8:01 19 /home/long/truncated",
                "4000-5000 r-xp 0 a8:01 20 /lib/libc.so.12.0",
                "5000-6000 rw-p 0 00:00 0"]
        self.assertEqual(netbsd_library_mappings("\n".join(rows), {(168, 1, 19)}),
                         ["/home/long/truncated", "/usr/lib/librefuse.so.2.0"])
        self.assertEqual(netbsd_library_mappings(rows[2], {(168, 1, 19)}), [])
        for output in ("", "incomplete row", rows[0] + "\nbroken", rows[0].replace("a8:01", "unknown")):
            with self.subTest(output=output), self.assertRaises(ValueError):
                netbsd_library_mappings(output, set())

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
