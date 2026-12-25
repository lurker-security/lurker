"""Real local file operations under an explicitly inert native mount boundary."""

import errno
import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.directories.namespace_directory import NamespaceDirectory, namespace_file_identity
from lurker_lab.suites.storage.payload_files import PayloadMismatch


class NamespaceDirectoryControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.expected={'system':platform.system(),'mountpoint':str(self.root),'readonly':False}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=self.expected))
        self.guard=MountGuard(str(self.root),self.expected,os.getuid());self.addCleanup(self.guard.close)
        self.guard.check_descriptor=Mock(side_effect=lambda fd,writable=False:mount_root_metadata(os.fstat(fd)))

    def directory(self,parent=None,name='owned'):
        value=NamespaceDirectory(self.guard if parent is None else parent,name)
        self.addCleanup(value.close)
        return value

    def test_create_rename_cross_parent_remove_and_parent_sync_use_original_inodes(self):
        parent=self.directory();child=self.directory(parent,'directory.before')
        first=parent.create('before.bin',b'fixed namespace bytes\0\n')
        second=child.create('child.bin',b'reversed fixed bytes')
        renamed=parent.rename_file('before.bin',parent,'after.bin',first)
        self.assertEqual((first['device'],first['inode']),(renamed['device'],renamed['inode']))
        self.assertTrue(renamed['old_name_absent'])
        self.assertEqual(child.rename_self('directory.after')['root'],child.original)
        moved=parent.rename_file('after.bin',child,'moved.bin',renamed)
        self.assertEqual(moved['sha256'],first['sha256'])
        self.assertTrue(moved['source_parent_synced'] and moved['target_parent_synced'])
        self.assertTrue(child.remove_file('child.bin',second)['absent'])
        self.assertTrue(child.remove_file('moved.bin',moved)['absent'])
        self.assertTrue(child.remove_self()['absent'])
        self.assertTrue(parent.remove_self()['absent'])
        self.assertEqual(list(self.root.iterdir()),[])

    def test_existing_destination_is_never_replaced(self):
        parent=self.directory();original=parent.create('before',b'fixed original')
        sentinel=parent.create('sentinel',b'protected sentinel')
        with self.assertRaisesRegex(ValueError,'still present'):parent.rename_file('before',parent,'sentinel',original)
        self.assertEqual(parent.read('before')[1]['sha256'],original['sha256'])
        self.assertEqual(parent.read('sentinel')[1]['sha256'],sentinel['sha256'])

    def test_rename_reports_failure_to_stat_the_original_descriptor(self):
        parent = self.directory()
        original = parent.create('before', b'fixed original')
        verified = parent.verified_file('before', original)
        fstat = os.fstat

        def stat_file(fd):
            if fd == verified[0] and (self.root / parent.name / 'after').exists():
                raise FileNotFoundError(errno.ENOENT, 'private path')
            return fstat(fd)

        with (patch.object(parent, 'verified_file', return_value=verified),
              patch.object(os, 'fstat', stat_file), self.assertRaises(PayloadMismatch) as caught):
            parent.rename_file('before', parent, 'after', original)
        self.assertEqual(caught.exception.observation, {'operation': 'stat-held-file',
                         'rename_completed': True, 'old_name_absent': True, 'native_errno': errno.ENOENT})

    def test_only_netbsd_and_dragonfly_msdos_allow_a_relocated_inode_on_the_held_file(self):
        attempts = [('NetBSD', 'msdos', True, True), ('NetBSD', 'ffs', True, False),
                    ('NetBSD', 'msdos', False, False), ('DragonFly', 'msdos', True, True),
                    ('DragonFly', 'msdos', False, False), ('DragonFly', 'ufs', True, False),
                    ('Darwin', 'msdos', True, False)]
        for index, (system, filesystem, held_matches, accepted) in enumerate(attempts):
            with self.subTest(system=system, filesystem=filesystem, held_matches=held_matches):
                parent = self.directory(name=f'rename-{index}')
                data = b'fixed rename payload'
                original = parent.create('before', data)
                descriptor, _, _ = parent.verified_file('before', original)
                renamed = original | {'inode': original['inode'] + 1}
                held = renamed if held_matches else original
                held = {key: value for key, value in held.items() if key != 'sha256'}
                with (patch.object(self.guard, 'expected', self.expected | {'system': system, 'filesystem': filesystem}),
                      patch.object(parent, 'verified_file', return_value=(descriptor, data, original)),
                      patch.object(parent, 'read', return_value=(data, renamed)),
                      patch('lurker_lab.suites.directories.namespace_directory.payload_file_record', return_value=held)):
                    if accepted:
                        result = parent.rename_file('before', parent, 'after', original)
                        self.assertEqual((result['inode'], result['sha256']), (renamed['inode'], original['sha256']))
                    else:
                        with self.assertRaisesRegex(PayloadMismatch, 'changed its original file identity'):
                            parent.rename_file('before', parent, 'after', original)

    def test_changed_bytes_and_replaced_inode_refuse_before_rename_or_delete(self):
        parent=self.directory();original=parent.create('before',b'fixed original')
        path=self.root/'owned/before';path.write_bytes(b'changed original')
        with self.assertRaises(PayloadMismatch) as changed:
            parent.rename_file('before',parent,'after',original)
        self.assertNotEqual(changed.exception.observation['observed_file']['sha256'],
                            changed.exception.observation['expected_file']['sha256'])
        self.assertFalse((path.parent/'after').exists())
        # Keep the original inode allocated. Immediate unlink/recreate can
        # reuse it within the native timestamp resolution on OpenBSD.
        path.rename(path.with_name('retained-original'));path.write_bytes(b'fixed original')
        self.assertNotEqual(path.stat().st_ino,original['inode'])
        with self.assertRaises(ValueError):parent.remove_file('before',original)
        self.assertEqual(path.read_bytes(),b'fixed original')

    def test_only_the_affected_fuse_engines_allow_namespace_timestamp_refresh(self):
        parent = self.directory()
        original = parent.create('before.bin', b'fixed original')
        stale = original | {'mtime_ns': original['mtime_ns'] + 11000, 'ctime_ns': original['ctime_ns'] - 22000}
        for system, filesystem, changed in (('FreeBSD', 'fusefs.cryfs', False), ('FreeBSD', 'fusefs.gocryptf', False),
                                            ('Darwin', 'fuse-t', False), ('Darwin', 'apfs', True),
                                            ('FreeBSD', 'fusefs', True), ('Linux', 'fusefs.cryfs', True),
                                            ('Linux', 'fuse-t', True)):
            with self.subTest(system=system, filesystem=filesystem):
                mount = self.expected | {'system': system, 'filesystem': filesystem}
                self.assertEqual(namespace_file_identity(mount, original) != namespace_file_identity(mount, stale), changed)
                for key in ('inode', 'device', 'mode', 'uid', 'gid', 'links', 'bytes', 'sha256'):
                    modified = stale | {key: 'different'}
                    self.assertNotEqual(namespace_file_identity(mount, original), namespace_file_identity(mount, modified))
        with patch.object(self.guard, 'expected', self.expected | {'system': 'FreeBSD', 'filesystem': 'fusefs.cryfs'}):
            result = parent.rename_file('before.bin', parent, 'after.bin', stale)
            self.assertEqual(result['sha256'], original['sha256'])
            self.assertTrue(result['old_name_absent'])
            self.assertEqual(result['mtime_ns'], original['mtime_ns'])

    def test_remove_verifies_absence_and_sync_without_stat_of_the_unlinked_inode(self):
        parent = self.directory()
        original = parent.create('remove.bin', b'fixed original')
        sibling = parent.create('keep.bin', b'protected sibling')
        removed = self.root / 'owned/remove.bin'

        def check_descriptor(descriptor, writable=False):
            info = os.fstat(descriptor)
            if info.st_ino == original['inode'] and not removed.exists():
                raise OSError(errno.EINVAL, 'declared cleared inode')
            return mount_root_metadata(info)

        self.guard.check_descriptor.side_effect = check_descriptor
        with patch('os.fsync', wraps=os.fsync) as sync:
            result = parent.remove_file('remove.bin', original)
        self.assertEqual(result['original']['inode'], original['inode'])
        self.assertEqual(result['original']['sha256'], original['sha256'])
        self.assertTrue(result['absent'] and result['parent_synced'])
        sync.assert_called_once_with(parent.descriptor)
        self.assertFalse(removed.exists())
        self.assertEqual(parent.read('keep.bin')[1]['sha256'], sibling['sha256'])

    def test_freebsd_ufs_move_allows_only_one_stable_forward_change_time_update(self):
        parent = self.directory()
        child = self.directory(parent, 'child')
        initial = parent.create('before.bin', b'fixed original')
        moved = parent.rename_file('before.bin', child, 'moved.bin', initial)
        old = moved | {'ctime_ns': moved['ctime_ns'] - 1}
        with self.assertRaises(PayloadMismatch):
            child.remove_file('moved.bin', old, after_rename=True)
        expected = self.expected | {'system': 'FreeBSD', 'filesystem': 'ufs'}
        with patch.object(self.guard, 'expected', expected):
            with self.assertRaises(PayloadMismatch):
                child.remove_file('moved.bin', old)
            with self.assertRaises(PayloadMismatch):
                child.remove_file('moved.bin', old | {'mtime_ns': moved['mtime_ns'] - 1}, after_rename=True)
            with self.assertRaises(PayloadMismatch):
                child.remove_file('moved.bin', moved | {'ctime_ns': moved['ctime_ns'] + 1}, after_rename=True)
            data, current = child.read('moved.bin')
            with patch.object(child, 'read', side_effect=[(data, current), (data, current | {'ctime_ns': moved['ctime_ns'] + 1})]):
                with self.assertRaises(PayloadMismatch):
                    child.remove_file('moved.bin', old, after_rename=True)
            removed = child.remove_file('moved.bin', old, after_rename=True)
        self.assertTrue(removed['absent'])
        self.assertEqual(removed['original']['ctime_ns'], moved['ctime_ns'])

    def test_freebsd_ufs_rechecks_delayed_change_time_before_a_second_rename(self):
        parent = self.directory()
        child = self.directory(parent, 'child')
        original = parent.create('before.bin', b'fixed original')
        recorded = parent.rename_file('before.bin', parent, 'after.bin', original)
        old = recorded | {'ctime_ns': recorded['ctime_ns'] - 1}
        with self.assertRaises(PayloadMismatch):
            parent.rename_file('after.bin', child, 'moved.bin', old, after_rename=True)
        with patch.object(self.guard, 'expected', self.expected | {'system': 'FreeBSD', 'filesystem': 'ufs'}):
            with self.assertRaises(PayloadMismatch):
                parent.rename_file('after.bin', child, 'moved.bin', old)
            with self.assertRaises(PayloadMismatch):
                parent.rename_file('after.bin', child, 'moved.bin', old | {'mtime_ns': 1}, after_rename=True)
            result = parent.rename_file('after.bin', child, 'moved.bin', old, after_rename=True)
        self.assertEqual(result['sha256'], original['sha256'])
        self.assertEqual(result['inode'], original['inode'])
        self.assertTrue(result['old_name_absent'])

    def test_symlink_and_multiple_links_refuse_before_mutation(self):
        parent=self.directory();original=parent.create('before',b'fixed original')
        path=self.root/'owned/before';os.link(path,path.parent/'alias')
        with self.assertRaises(ValueError):parent.remove_file('before',original)
        (path.parent/'alias').unlink();path.unlink();path.symlink_to(self.root/'unrelated')
        with self.assertRaises(ValueError):parent.rename_file('before',parent,'after',original)
        self.assertTrue(path.is_symlink())

    def test_replaced_ancestor_refuses_file_creation_below_held_child(self):
        parent=self.directory();child=self.directory(parent,'child')
        (self.root/'owned').rename(self.root/'original');(self.root/'owned').mkdir()
        with self.assertRaisesRegex(ValueError,'original named inode'):child.create('forbidden',b'new bytes')
        self.assertFalse((self.root/'original/child/forbidden').exists())

    def test_foreign_descriptor_refuses_and_preserves_created_directory_for_review(self):
        self.guard.check_descriptor.side_effect=ValueError('declared foreign kernel mount')
        with self.assertRaises(ValueError):self.directory()
        self.assertEqual(list((self.root/'owned').iterdir()),[])

    def test_unexpected_entry_prevents_directory_removal(self):
        parent=self.directory();parent.create('unexpected',b'kept')
        with self.assertRaisesRegex(ValueError,'not empty'):parent.remove_self()
        self.assertEqual(parent.read('unexpected')[0],b'kept')

    def test_sync_failure_after_rename_keeps_both_file_bytes_and_new_name(self):
        parent=self.directory();original=parent.create('before',b'fixed original')
        with patch('os.fsync',side_effect=OSError('declared sync failure')):
            with self.assertRaises(OSError):parent.rename_file('before',parent,'after',original)
        self.assertFalse((self.root/'owned/before').exists())
        self.assertEqual((self.root/'owned/after').read_bytes(),b'fixed original')

    def test_other_mount_guard_and_traversal_are_refused(self):
        parent=self.directory();other=Mock(spec=NamespaceDirectory);other.guard=object()
        with self.assertRaises(ValueError):parent.rename_file('before',other,'after',{})
        with self.assertRaises(ValueError):self.directory(parent,'../foreign')
