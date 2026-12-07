from pathlib import Path
import tempfile
import unittest

from lurker_lab.environment.netbsd_fuse_probe import mapped_symbol


class NetBSDFuseMappingTests(unittest.TestCase):
    def test_native_function_address_requires_its_exact_file_and_inode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "librefuse.so.2.0"
            library.write_bytes(b"native ELF")
            alias = root / "librefuse.so.2"
            alias.symlink_to(library.name)
            line = f"00001000-00002000 r-xp 00000000 a8:01 {library.stat().st_ino}     {library}"
            self.assertEqual(mapped_symbol(line, 0x1500, alias), library)
            for changed in (line.replace("r-xp", "r--p"), line.replace(str(library.stat().st_ino), "0"), "", line + "\n" + line):
                with self.subTest(mapping=changed), self.assertRaises(ValueError):
                    mapped_symbol(changed, 0x1500, alias)
            foreign = root / "foreign.so"
            foreign.write_bytes(b"another library")
            with self.assertRaisesRegex(ValueError, "different native library"):
                mapped_symbol(line.replace(str(library), str(foreign)), 0x1500, alias)


if __name__ == "__main__":
    unittest.main()
