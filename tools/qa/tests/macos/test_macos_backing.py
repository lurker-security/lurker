from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos import macos_backing as backing
from lurker_lab.suites.macos.macos_backing import (IMAGE_BYTES, backing_command, backing_file, backing_transport,
                                           exact_transport, macos_ufs2_capabilities)


class MacBackingControls(unittest.TestCase):
    def test_exfat_worker_checks_the_selected_driver_path_and_hash_before_launch(self):
        digest = 'a' * 64
        member = 'Lurker.app/Contents/Helpers/fuse-exfat-macfuse'
        protected = '/opt/srv/build/lurker/protected/macos-apps/' + '1' * 32 + '/' + member
        with (patch.object(backing, 'administrator_file', return_value=(protected, digest)) as check,
              patch.object(backing.os, 'access', return_value=True)):
            driver = {'path': protected, 'sha256': digest}
            self.assertEqual(backing.backing_driver('exfat', driver), (protected, digest))
            check.assert_called_once_with(Path(protected), digest)
            for path in (protected + '.old', '/Applications/' + member):
                with self.assertRaises(ValueError):
                    backing.backing_driver('exfat', {'path': path, 'sha256': digest})
            with self.assertRaises(ValueError):
                backing.backing_driver('exfat', {'path': protected, 'sha256': 'b' * 64})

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
        ufs2 = backing_command('ufs2', '/driver', '/case/source', '/case/mount', 501, 20)
        self.assertEqual(ufs2, ['/driver', '-f', '-o', 'rw,nodev,nosuid', '/case/source', '/case/mount'])

    def test_macfuse_ext2_mount_type_is_admitted_only_for_the_ext4_backing(self):
        line = '/case/owned.cdr on /case/backing (macfuse_ext2, local, nodev, nosuid, synchronous)'
        self.assertTrue(backing_transport(line, 'ext4'))
        self.assertFalse(backing_transport(line, 'exfat'))
        self.assertFalse(backing_transport(line, 'ufs2'))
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

    def test_plain_ufs2_binds_the_primary_superblock_and_qualified_driver(self):
        capabilities = {'ufs2_write_protocol': 1, 'ufs2_directory_protocol': 1}
        self.assertTrue(macos_ufs2_capabilities(capabilities))
        self.assertFalse(macos_ufs2_capabilities(capabilities | {'ufs2_write_protocol': True}))
        self.assertFalse(macos_ufs2_capabilities({'ufs2_write_protocol': 1}))
        self.assertTrue(backing_transport('ufs on /case/backing (macfuse, nodev, nosuid)', 'ufs2'))
        self.assertFalse(backing_transport('ufs on /case/backing (macfuse, nodev)', 'ufs2'))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'raw.cdr'
            superblock = bytearray(2048)
            struct.pack_into('<4I', superblock, 44, 1, 32768, 4096, 8)
            struct.pack_into('<2I', superblock, 144, 0x1234, 0x5678)
            superblock[1372:1376] = bytes.fromhex('19015419')
            with path.open('xb') as stream:
                stream.truncate(IMAGE_BYTES)
                stream.seek(65536)
                stream.write(superblock)
            path.chmod(0o600)
            facts = backing_file(path, 'ufs2')
            self.assertEqual((facts['filesystem_id'], facts['fragment_bytes']), ('0000123400005678', 4096))
            with path.open('r+b') as stream:
                stream.seek(65536 + 144)
                stream.write(bytes(8))
            with self.assertRaisesRegex(ValueError, 'geometry and filesystem ID'):
                backing_file(path, 'ufs2')
