from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.macos_backing import IMAGE_BYTES, backing_command, backing_file, backing_transport, exact_transport


class MacBackingControls(unittest.TestCase):
    def test_transport_requires_local_macos_driver_and_writable_flags(self):
        self.assertTrue(exact_transport('driver on /case/mount (macfuse, local, nodev)', 'macfuse', 'local'))
        self.assertTrue(exact_transport('raw.cdr on /case/mount (macfuse, nodev, nosuid, synchronous)', 'macfuse'))
        self.assertTrue(exact_transport('file:///session on /case/mount (fuse-t, local, fskit)', 'fuse-t', 'local', 'fskit'))
        for line in ('root on /case/mount (nfs, local, fskit)', 'root on /case/mount (fuse-t, local, nofskit)',
                     'root on /case/mount (fuse-t, local, fskit, read-only)'):
            self.assertFalse(exact_transport(line, 'fuse-t', 'local', 'fskit'))

    def test_driver_argv_uses_the_fixed_plain_regular_file_routes(self):
        ext4 = backing_command('ext4', '/driver', '/case/source', '/case/mount', 501, 20)
        self.assertEqual(ext4[-2:], ['-o', 'rw+,debug,noapplexattr'])
        exfat = backing_command('exfat', '/driver', '/case/source', '/case/mount', 777, 44)
        self.assertEqual(exfat[-2:], ['/case/source', '/case/mount'])
        self.assertIn('uid=777,gid=44', exfat[3])

    def test_macfuse_ext2_mount_type_is_admitted_only_for_the_ext4_backing(self):
        line = '/case/owned.cdr on /case/backing (macfuse_ext2, local, nodev, nosuid, synchronous)'
        self.assertTrue(backing_transport(line, 'ext4'))
        self.assertFalse(backing_transport(line, 'exfat'))
        self.assertFalse(backing_transport('/case/owned.cdr on /case/backing (macfuse_ext2, read-only)', 'ext4'))

    def test_plain_exfat_requires_the_matching_regular_file_geometry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'raw.cdr'
            header = bytearray(512)
            header[3:11] = b'EXFAT   '
            header[108] = 9
            header[72:80] = (IMAGE_BYTES // 512).to_bytes(8, 'little')
            with path.open('xb') as stream:
                stream.write(header)
                stream.truncate(IMAGE_BYTES)
            path.chmod(0o600)
            self.assertEqual(backing_file(path, 'exfat')['signature'], b'EXFAT   '.hex())
            with path.open('r+b') as stream:
                stream.seek(108)
                stream.write(b'\x08')
            with self.assertRaisesRegex(ValueError, 'matching native volume header'):
                backing_file(path, 'exfat')
