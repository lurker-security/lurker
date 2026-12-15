from pathlib import Path
import os
import tempfile
import unittest

from lurker_lab.common.checks.netbsd_fuse_probe import mapped_symbol


class NetBSDFuseMappingTests(unittest.TestCase):
    def test_native_function_address_requires_its_exact_file_and_inode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "librefuse.so.2.0"
            library.write_bytes(b"native ELF")
            alias = root / "librefuse.so.2"
            alias.symlink_to(library.name)
            info = library.stat()
            device = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}"
            line = f"00001000-00002000 r-xp 00000000 {device} {info.st_ino}     {library}"
            self.assertEqual(mapped_symbol(line, 0x1500, alias), library)
            self.assertEqual(mapped_symbol(line.replace(str(library), str(root / "truncated")), 0x1500, alias), library)
            for changed in (line.replace("r-xp", "r--p"), line.replace(str(info.st_ino), "0"),
                            line.replace(device, "ff:ff"), "", line + "\n" + line):
                with self.subTest(mapping=changed), self.assertRaises(ValueError):
                    mapped_symbol(changed, 0x1500, alias)
            foreign = root / "foreign.so"
            foreign.write_bytes(b"another library")
            with self.assertRaisesRegex(ValueError, "different native library"):
                mapped_symbol(line.replace(str(library), str(foreign)), 0x1500, alias)


if __name__ == "__main__":
    unittest.main()
