import copy
import os
from pathlib import Path
import platform
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard, linux_mount_identity, mount_unescape, mounted_mode_matches


class MountedIdentityControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve();self.proc=self.root/'proc'
        (self.proc/'self/fdinfo').mkdir(parents=True);(self.proc/'self/ns').mkdir()
        (self.proc/'self/ns/mnt').symlink_to('mnt:[123]')
        self.path=self.root/'owned mount';self.path.mkdir()
        self.fd=open_mount_directory(str(self.path));self.addCleanup(os.close,self.fd)
        info=os.fstat(self.fd)
        self.row='35 24 '+str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev))+' / '+str(self.path).replace(' ',r'\040')+' rw - ext4 /dev/owned rw\n'
        (self.proc/'self/mountinfo').write_text(self.row)
        (self.proc/'self/fdinfo'/str(self.fd)).write_text('pos:\t0\nmnt_id:\t35\nino:\t'+str(info.st_ino)+'\n')

    def test_linux_exact_mount_binds_device_fd_mount_id_namespace_and_escaped_path(self):
        value=linux_mount_identity(str(self.path),self.fd,self.proc)
        self.assertEqual((value['mountpoint'],value['mount_id'],value['namespace']),(str(self.path),'35','mnt:[123]'))
        self.assertEqual(value['root'],mount_root_metadata(os.fstat(self.fd)))
        self.assertIs(value['readonly'],False)

    def test_netbsd_fat32_permission_check_excludes_only_the_archive_state_bit(self):
        mount = {'system': 'NetBSD', 'filesystem': 'msdos'}
        self.assertTrue(mounted_mode_matches(mount, 0o240700, 0o40700))
        self.assertTrue(mounted_mode_matches(mount, 0o100700, 0o300700))
        for invalid in (0o240720, 0o244700, 0o300700, 0o640700):
            with self.subTest(mode=oct(invalid)):
                self.assertFalse(mounted_mode_matches(mount, invalid, 0o40700))
        self.assertFalse(mounted_mode_matches(mount | {'filesystem': 'ffs'}, 0o240700, 0o40700))
        self.assertFalse(mounted_mode_matches(mount | {'system': 'OpenBSD'}, 0o240700, 0o40700))

    def test_absent_duplicate_wrong_fd_or_device_and_ambiguous_access_refuse(self):
        for row in (self.row.replace(str(self.path).replace(' ',r'\040'),'/other'),self.row+self.row.replace('35 24','36 24'),
                    self.row.replace('35 24','36 24'),self.row.replace(' rw -',' ro,rw -'),self.row.replace(' - ext4',' - ext4').replace('/dev/owned rw','/dev/owned defaults')):
            (self.proc/'self/mountinfo').write_text(row)
            with self.assertRaises(ValueError):linux_mount_identity(str(self.path),self.fd,self.proc)

    def test_one_readonly_layer_prevents_writes_even_if_the_other_layer_is_readwrite(self):
        (self.proc/'self/mountinfo').write_text(self.row.replace('/dev/owned rw','/dev/owned ro'))
        self.assertIs(linux_mount_identity(str(self.path),self.fd,self.proc)['readonly'],True)

    def test_btrfs_subvolume_device_can_differ_but_requires_both_descriptor_mount_and_inode_proof(self):
        info=os.fstat(self.fd)
        device=str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev))
        other=str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev)^1)
        row=self.row.replace(' ext4 ',' btrfs ').replace(' '+device+' ',' '+other+' ')
        (self.proc/'self/mountinfo').write_text(row)
        observed=linux_mount_identity(str(self.path),self.fd,self.proc)
        self.assertEqual(observed['filesystem_device'],other)
        self.assertEqual(observed['root']['device'],info.st_dev)
        (self.proc/'self/mountinfo').write_text(row.replace(' btrfs ',' ext4 '))
        with self.assertRaisesRegex(ValueError,'complete native mount identity'):
            linux_mount_identity(str(self.path),self.fd,self.proc)
        (self.proc/'self/mountinfo').write_text(row)
        for packet in ('mnt_id:\t36\nino:\t'+str(info.st_ino)+'\n','mnt_id:\t35\nino:\t'+str(info.st_ino+1)+'\n',
                       'mnt_id:\t35\n','mnt_id:\t35\nmnt_id:\t35\nino:\t'+str(info.st_ino)+'\n'):
            (self.proc/'self/fdinfo'/str(self.fd)).write_text(packet)
            with self.assertRaisesRegex(ValueError,'complete native mount identity'):
                linux_mount_identity(str(self.path),self.fd,self.proc)

    def test_escape_decoder_cannot_turn_an_escaped_backslash_into_a_second_escape(self):
        self.assertEqual(mount_unescape(r'/path\134040'),r'/path\040')
        self.assertEqual(mount_unescape(r'/path\040space'),'/path space')
        with self.assertRaises(ValueError):mount_unescape(r'/unknown\777')

    def test_apfs_volume_device_can_differ_from_its_backing_block_device(self):
        info = os.fstat(self.fd)
        anonymous = SimpleNamespace(st_dev=os.makedev(0, 42), st_ino=info.st_ino,
                                    st_uid=info.st_uid, st_gid=info.st_gid, st_mode=info.st_mode)
        mountinfo = self.proc / 'self/mountinfo'
        path = str(self.path).replace(' ', r'\040')
        row = f'35 24 253:0 / {path} rw - apfs /dev/mapper/owned rw\n'
        mountinfo.write_text(row)
        with patch('lurker_lab.suites.storage.mounted_identity.os.fstat', return_value=anonymous):
            observed = linux_mount_identity(str(self.path), self.fd, self.proc)
            self.assertEqual(observed['filesystem_device'], '253:0')
            self.assertEqual(observed['root']['device'], os.makedev(0, 42))
            mountinfo.write_text(row.replace('253:0', '0:43'))
            with self.assertRaisesRegex(ValueError, 'complete native mount identity'):
                linux_mount_identity(str(self.path), self.fd, self.proc)
            mountinfo.write_text(row.replace('35 24', '36 24'))
            with self.assertRaisesRegex(ValueError, 'complete native mount identity'):
                linux_mount_identity(str(self.path), self.fd, self.proc)

    def test_guard_refuses_os_root_root_identity_and_a_replaced_mount_before_io(self):
        expected={'system':platform.system(),'mountpoint':str(self.path),'readonly':False,'root':mount_root_metadata(os.fstat(self.fd))}
        with self.assertRaises(ValueError):MountGuard('/',expected,os.getuid())
        with self.assertRaises(ValueError):MountGuard(str(self.path),expected,0)
        with patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=copy.deepcopy(expected)) as observe:
            with MountGuard(str(self.path),expected,os.getuid()) as guard:
                self.assertEqual(guard.check(writable=True),expected)
                observe.return_value=expected|{'root':{}}
                with self.assertRaisesRegex(ValueError,'identity changed'):guard.check(writable=True)
            self.assertIsNone(guard.descriptor)

    def test_guard_allows_readonly_verification_but_never_readonly_mutation(self):
        expected={'system':platform.system(),'mountpoint':str(self.path),'readonly':True}
        with patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=expected):
            with MountGuard(str(self.path),expected,os.getuid()) as guard:
                guard.check()
                with self.assertRaisesRegex(ValueError,'write access'):guard.check(writable=True)

    def test_expected_mount_record_is_frozen_and_boolean_metadata_cannot_replace_an_integer(self):
        expected={'system':platform.system(),'mountpoint':str(self.path),'readonly':False,'root':{'inode':1}}
        with patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=copy.deepcopy(expected)) as observe:
            with MountGuard(str(self.path),expected,os.getuid()) as guard:
                expected['root']['inode']=2
                self.assertEqual(guard.check()['root']['inode'],1)
                observe.return_value=guard.expected|{'root':{'inode':True}}
                with self.assertRaisesRegex(ValueError,'identity changed'):guard.check()

    def test_payload_descriptor_must_share_the_frozen_mount_and_cannot_be_a_fifo(self):
        file=self.path/'file';file.write_bytes(b'public fixture')
        fd=os.open(file,os.O_RDONLY | os.O_NOFOLLOW);self.addCleanup(os.close,fd)
        expected={'system':platform.system(),'mountpoint':str(self.path),'readonly':False,
                  'root':mount_root_metadata(os.fstat(self.fd)),'mount_id':'35'}
        with patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=expected):
            with MountGuard(str(self.path),expected,os.getuid()) as guard:
                if platform.system()=='Linux':
                    with patch('pathlib.Path.read_text',return_value='mnt_id:\t35\nino:\t'+str(os.fstat(fd).st_ino)+'\n'):
                        self.assertEqual(guard.check_descriptor(fd)['inode'],os.fstat(fd).st_ino)
                    with patch('pathlib.Path.read_text',return_value='mnt_id:\t36\nino:\t'+str(os.fstat(fd).st_ino)+'\n'):
                        with self.assertRaisesRegex(ValueError,'different kernel mount'):guard.check_descriptor(fd)
                else:
                    from unittest.mock import Mock
                    guard.probe=Mock()
                    guard.check_descriptor(fd)
                    guard.probe.same_mount.assert_called_once_with(fd,expected)
                fifo=self.path/'fifo';os.mkfifo(fifo)
                held=os.open(fifo,os.O_RDONLY | os.O_NONBLOCK)
                try:
                    with self.assertRaisesRegex(ValueError,'regular member'):guard.check_descriptor(held)
                finally:os.close(held)


@unittest.skipUnless(platform.system()=='Linux','native Linux descriptor identity is required')
class NativeLinuxMountIdentityControls(unittest.TestCase):
    def test_native_root_is_observable_but_not_a_disposable_payload_target(self):
        descriptor=open_mount_directory('/')
        try:
            expected=linux_mount_identity('/',descriptor)
            self.assertEqual(expected['root'],mount_root_metadata(os.fstat(descriptor)))
            self.assertEqual(expected['mountpoint'],'/')
        finally:os.close(descriptor)
        with self.assertRaisesRegex(ValueError,'disposable native mount'):MountGuard('/',expected,os.getuid())

    def test_plain_unmounted_directory_never_supplies_a_native_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path=str(Path(directory).resolve());descriptor=open_mount_directory(path)
            try:
                with self.assertRaisesRegex(ValueError,'exact live native mount'):linux_mount_identity(path,descriptor)
            finally:os.close(descriptor)
