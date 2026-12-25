"""I/O protocol controls; native mount admission is checked separately."""

import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY, PayloadDirectory, PayloadMismatch


class PayloadFileControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve();self.root.chmod(0o700)
        expected={'system':platform.system(),'mountpoint':str(self.root),'readonly':False}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=expected))
        self.guard=MountGuard(str(self.root),expected,os.getuid());self.addCleanup(self.guard.close)
        self.guard.check_descriptor=Mock(side_effect=lambda fd,writable=False:mount_root_metadata(os.fstat(fd)))

    def test_exclusive_private_creation_read_append_and_directory_sync(self):
        with PayloadDirectory(self.guard,create=True) as payload:
            written=payload.create('page.txt',b'fixed public bytes\n')
            self.assertTrue(written['file_synced'])
            data,original=payload.read('page.txt')
            self.assertEqual(data,b'fixed public bytes\n')
            payload.append('page.txt',b'append\n',original)
            self.assertEqual(payload.read('page.txt')[0],b'fixed public bytes\nappend\n')
            payload.sync();payload.sync(root=True)
            self.assertEqual(payload.names(),{'page.txt'})
            self.assertEqual(os.stat(self.root/PAYLOAD_DIRECTORY).st_mode & 0o777,0o700)
            self.assertEqual(os.stat(self.root/PAYLOAD_DIRECTORY/'page.txt').st_mode & 0o777,0o600)

    def test_only_dragonfly_msdos_root_einval_uses_a_second_held_directory(self):
        import errno
        from lurker_lab.suites.storage.payload_files import sync_directory

        invalid = OSError(errno.EINVAL, 'no root entry')
        io = OSError(errno.EIO, 'write failure')
        with (PayloadDirectory(self.guard, create=True) as payload,
              patch.dict(self.guard.expected, system='DragonFly', filesystem='msdos'),
              patch.object(self.guard, 'check'), patch('os.fsync', side_effect=[invalid, None]) as sync):
            proof = payload.sync(root=True)
            self.assertEqual(proof, dict(synced=True, root_errno=errno.EINVAL, method='msdos-payload-directory'))
            self.assertEqual(sync.call_count, 2)
            self.assertNotEqual(sync.call_args.args[0], self.guard.descriptor)
            for descriptor, errors in ((self.guard.descriptor, [io]), (payload.descriptor, [invalid]),
                                       (self.guard.descriptor, [invalid, io])):
                sync.side_effect = errors
                with self.assertRaises(OSError) as failed:
                    sync_directory(self.guard, descriptor)
                self.assertIs(failed.exception, errors[-1])
            for change in (dict(system='NetBSD'), dict(filesystem='ufs')):
                sync.side_effect = [invalid]
                with patch.dict(self.guard.expected, change), self.assertRaises(OSError):
                    payload.sync(root=True)

    def test_existing_payload_and_existing_entry_are_preserved(self):
        with PayloadDirectory(self.guard,True) as payload:
            payload.create('sentinel',b'original')
            with self.assertRaises(FileExistsError):payload.create('sentinel',b'replacement')
            self.assertEqual(payload.read('sentinel')[0],b'original')
        with self.assertRaises(FileExistsError):PayloadDirectory(self.guard,True)

    def test_short_native_reads_are_completed_without_changing_the_expected_bytes(self):
        original=os.pread
        with PayloadDirectory(self.guard,True) as payload:
            payload.create('file',b'public bytes in several native reads')
            with patch('os.pread',side_effect=lambda fd,count,offset:original(fd,min(count,3),offset)):
                self.assertEqual(payload.read('file')[0],b'public bytes in several native reads')

    def test_changed_file_metadata_reports_the_held_and_named_observations(self):
        original = os.pread
        with PayloadDirectory(self.guard, True) as payload:
            payload.create('file', b'fixed bytes')
            path = self.root / PAYLOAD_DIRECTORY / 'file'
            info = path.stat()

            def read_and_change_timestamp(descriptor, count, offset):
                if offset == 0:
                    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1000000000))
                return original(descriptor, count, offset)

            with patch('os.pread', side_effect=read_and_change_timestamp), self.assertRaises(PayloadMismatch) as caught:
                payload.read('file')
            observation = caught.exception.observation
            self.assertEqual(observation['observed_bytes'], len(b'fixed bytes'))
            self.assertEqual(observation['before']['mtime_ns'], info.st_mtime_ns)
            self.assertEqual(observation['descriptor_after'], observation['path_after'])
            self.assertNotEqual(observation['before']['mtime_ns'], observation['path_after']['mtime_ns'])

    def test_freebsd_ufs_change_time_can_settle_only_after_a_verified_rename(self):
        self.guard.expected.update(system='FreeBSD', filesystem='ufs')
        native_read = os.pread
        with PayloadDirectory(self.guard, True) as payload:
            written = payload.create('file', b'fixed bytes')
            native_open = payload._open_regular

            def open_with_older_ctime(name, flags):
                descriptor, record = native_open(name, flags)
                return descriptor, record | {'ctime_ns': record['ctime_ns'] - 1_000_000}

            with patch.object(payload, '_open_regular', side_effect=open_with_older_ctime):
                with self.assertRaises(PayloadMismatch):
                    payload.read('file')
                data, observed = payload.read('file', after_rename=True)
                self.assertEqual((data, observed['ctime_ns']), (b'fixed bytes', written['ctime_ns']))

                replies = iter((b'other bytes', b'fixed bytes'))
                def read_with_different_bytes(descriptor, count, offset):
                    return next(replies) if offset == 0 else native_read(descriptor, count, offset)

                with patch('os.pread', side_effect=read_with_different_bytes), self.assertRaises(PayloadMismatch) as caught:
                    payload.read('file', after_rename=True)
                self.assertFalse(caught.exception.observation['repeated_bytes_match'])

    @unittest.skipUnless(platform.system() == 'Linux', 'requires the Linux Cryptomator mount type')
    def test_cryptomator_time_refresh_requires_identical_bytes_on_a_second_read(self):
        self.guard.expected['filesystem'] = 'fuse.fuse-nio-adapter'
        native_read = os.pread
        with PayloadDirectory(self.guard, True) as payload:
            canonical = payload.create('file', b'fixed bytes')
            native_open = payload._open_regular

            def open_with_cached_time(name, flags):
                descriptor, record = native_open(name, flags)
                return descriptor, record | {'mtime_ns': record['mtime_ns'] + 1416032}

            for original_bytes in (b'fixed bytes', b'other bytes'):
                with self.subTest(original_bytes=original_bytes):
                    reads = []

                    def read(descriptor, count, offset):
                        if offset == 0:
                            reads.append(offset)
                            if len(reads) == 1:
                                return original_bytes
                        return native_read(descriptor, count, offset)

                    with patch.object(payload, '_open_regular', side_effect=open_with_cached_time), patch('os.pread', side_effect=read):
                        if original_bytes == b'fixed bytes':
                            data, record = payload.read('file')
                            self.assertEqual(data, b'fixed bytes')
                            self.assertEqual(record['mtime_ns'], canonical['mtime_ns'])
                        else:
                            with self.assertRaises(PayloadMismatch) as caught:
                                payload.read('file')
                            self.assertFalse(caught.exception.observation['repeated_bytes_match'])
                    self.assertEqual(len(reads), 2)

    def test_links_fifo_and_multiple_links_are_refused_before_the_entry_is_opened(self):
        with PayloadDirectory(self.guard,True) as payload:
            payload.create('original',b'original')
            path=self.root/PAYLOAD_DIRECTORY
            (path/'link').symlink_to(path/'original')
            os.mkfifo(path/'fifo')
            os.link(path/'original',path/'hard')
            for name in ('link','fifo','hard','original'):
                with self.subTest(name=name),self.assertRaisesRegex(ValueError,'bounded regular inode'):
                    payload.read(name)

    def test_replaced_directory_is_not_used_and_both_inodes_are_preserved(self):
        with PayloadDirectory(self.guard,True) as payload:
            path=self.root/PAYLOAD_DIRECTORY
            path.rename(self.root/'original-directory');path.mkdir()
            with self.assertRaisesRegex(ValueError,'original inode identity'):payload.create('file',b'bytes')
            self.assertEqual(list(path.iterdir()),[])
            self.assertEqual(list((self.root/'original-directory').iterdir()),[])

    def test_append_refuses_a_replaced_verified_file_without_modifying_it(self):
        with PayloadDirectory(self.guard,True) as payload:
            payload.create('page.txt',b'original')
            _,original=payload.read('page.txt')
            path=self.root/PAYLOAD_DIRECTORY/'page.txt'
            path.rename(path.with_name('original.txt'));path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'verified original inode'):payload.append('page.txt',b'append',original)
            self.assertEqual(path.read_bytes(),b'changed')

    def test_unknown_names_and_large_bytes_do_not_create_an_entry(self):
        with PayloadDirectory(self.guard,True) as payload:
            for name in ('../outside','/outside','.','..','bad\0name'):
                with self.assertRaises(ValueError):payload.create(name,b'bytes')
            with self.assertRaises(ValueError):payload.create('large',b'x'*(4*1024*1024+1))
            self.assertEqual(payload.names(),set())

    def test_foreign_descriptor_refusal_stops_the_first_write(self):
        with PayloadDirectory(self.guard,True) as payload:
            self.guard.check_descriptor.side_effect=ValueError('foreign mount')
            with self.assertRaisesRegex(ValueError,'foreign mount'):payload.create('file',b'bytes')
            self.assertFalse((self.root/PAYLOAD_DIRECTORY/'file').exists())

    def test_each_inventory_sees_new_entries_without_reusing_or_changing_the_held_cursor(self):
        with PayloadDirectory(self.guard,True) as payload:
            payload.create('first',b'first')
            self.assertEqual(payload.names(),{'first'})
            with os.scandir(payload.descriptor) as entries:list(entries)
            position=os.lseek(payload.descriptor,0,os.SEEK_CUR)
            payload.create('second',b'second')
            self.assertEqual(payload.names(),{'first','second'})
            self.assertEqual(payload.names(),{'first','second'})
            self.assertEqual(os.lseek(payload.descriptor,0,os.SEEK_CUR),position)
