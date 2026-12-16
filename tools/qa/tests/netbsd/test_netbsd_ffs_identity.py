import unittest

from lurker_lab.suites.netbsd.netbsd_ffs_identity import ffs_mount_record, ffs_superblock_identity


SUPERBLOCK = (
    "file system: /dev/rcgd0d\n"
    "format\tFFSv2\n"
    "endian\tlittle-endian\n"
    "location 65536\t(-b 128)\n"
    "magic\t19540119\ttime\tThu Mar 10 15:00:00 2022\n"
    "superblock location\t65536\tid\t[ 5da1ec62 569ee376 ]\n"
)


class NetBSDFfsIdentityTests(unittest.TestCase):
    def test_superblock_observation_binds_native_format_and_identity(self):
        self.assertEqual(ffs_superblock_identity(SUPERBLOCK, "/dev/rcgd0d")["filesystem_id"], "5da1ec62:569ee376")
        for invalid in (SUPERBLOCK.replace("FFSv2", "FFSv1"), SUPERBLOCK.replace("FFSv2", "FFSv2ea"),
                        SUPERBLOCK.replace("rcgd0d", "rcgd1d"), SUPERBLOCK.replace("5da1ec62 569ee376", "0 0")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ffs_superblock_identity(invalid, "/dev/rcgd0d")

    def test_plain_vnode_requires_its_assigned_raw_provider(self):
        plain = SUPERBLOCK.replace("rcgd0d", "rvnd0d")
        self.assertEqual(ffs_superblock_identity(plain, "/dev/rvnd0d", provider="vnd")["filesystem"], "ufs2")
        for device, provider in (("/dev/rvnd0d", "cgd"), ("/dev/rvnd1d", "vnd"), ("/dev/rcgd0d", "vnd")):
            with self.subTest(device=device, provider=provider), self.assertRaises(ValueError):
                ffs_superblock_identity(plain, device, provider=provider)

    def test_ffs1_requires_the_native_format_magic_and_primary_offset(self):
        ffs1 = SUPERBLOCK.replace("FFSv2", "FFSv1").replace("19540119", "11954").replace("65536", "8192")
        self.assertEqual(ffs_superblock_identity(ffs1, "/dev/rcgd0d", filesystem="ufs1"), {
            "filesystem": "ufs1", "filesystem_id": "5da1ec62:569ee376", "superblock_offset": 8192,
        })
        with self.assertRaises(ValueError):
            ffs_superblock_identity(ffs1, "/dev/rcgd0d")
        with self.assertRaises(ValueError):
            ffs_superblock_identity(ffs1.replace("8192", "65536"), "/dev/rcgd0d", filesystem="ufs1")

    def test_read_write_and_journaling_are_required_for_the_exact_held_mount(self):
        descriptor = {"system": "NetBSD", "filesystem": "ffs", "fsid_authority": "descriptor", "readonly": False,
                      "mountpoint": "/work/mnt", "source": "/dev/cgd0d"}
        row = {"type": "ffs", "source": "/dev/cgd0d", "target": "/work/mnt", "flags": ["local", "log"]}
        self.assertEqual(ffs_mount_record([row], descriptor), row)
        for rows in ([row | {"flags": ["local"]}], [row | {"flags": ["log", "read-only"]}],
                     [row, row | {"target": "/other/mnt"}], [row | {"source": "/dev/cgd1d"}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                ffs_mount_record(rows, descriptor)
