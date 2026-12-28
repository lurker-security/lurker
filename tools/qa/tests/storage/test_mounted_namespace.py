"""Namespace receipt controls with public protocol bytes and an inert mount guard."""

import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import (FREEBSD_EXFAT_MTIME_NS, NAMESPACE_ACTIONS, NAMESPACE_SHA256, REVERSED_SHA256,
                                                NamespaceFailure, namespace_bytes, run_namespace_phase)
from lurker_lab.suites.storage.mounted_payload import payload_journal_path
from lurker_lab.suites.directories.namespace_directory import NamespaceDirectory
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY
from lurker_lab.suites.storage import payload_files


class MountedNamespaceControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve();self.mount=self.root/'mount';self.mount.mkdir(mode=0o700)
        expected={'system':platform.system(),'mountpoint':str(self.mount),'readonly':False}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=expected))
        self.guard=MountGuard(str(self.mount),expected,os.getuid());self.addCleanup(self.guard.close)
        self.guard.check_descriptor=Mock(side_effect=lambda fd,writable=False:mount_root_metadata(os.fstat(fd)))
        def boundary(guard,value):
            if Path(value).is_relative_to(self.mount):return payload_journal_path(guard,value)
            return Path(value)
        self.enterContext(patch('lurker_lab.suites.storage.mounted_namespace.payload_journal_path',side_effect=boundary))
        self.inputs={name:('fixed public protocol '+name+'\n').encode() for name in ('bitcoin.pdf','ethereum.pdf','transformer.pdf','page.txt')}
        protected=self.mount/PAYLOAD_DIRECTORY;protected.mkdir(mode=0o700)
        for name,data in self.inputs.items():(protected/name).write_bytes(data)
        self.enterContext(patch('lurker_lab.suites.storage.mounted_namespace.verified_payloads',return_value=self.inputs))

    def run_phase(self):return run_namespace_phase(self.guard,self.inputs,'write',self.root/'namespace')

    def test_fixed_binary_and_reversed_bytes_have_the_original_pinned_identities(self):
        data=namespace_bytes()
        self.assertEqual((len(data),hashlib.sha256(data).hexdigest(),hashlib.sha256(data[::-1]).hexdigest()),
                         (32794,NAMESPACE_SHA256,REVERSED_SHA256))
        self.assertIn(bytes(range(256)),data)

    def test_all_individual_actions_and_protected_metadata_have_durable_receipts(self):
        value=self.run_phase()
        self.assertEqual(value['status'],'PASS')
        self.assertEqual([entry['id'] for entry in value['actions']],list(NAMESPACE_ACTIONS))
        self.assertTrue(all(entry['status']=='PASS' for entry in value['actions']))
        self.assertTrue(value['protected_unchanged'])
        self.assertEqual(value['protected_before'],value['protected_after'])
        self.assertFalse(value['namespace_directory_remaining'])
        self.assertEqual(set(p.name for p in self.mount.iterdir()),{PAYLOAD_DIRECTORY})
        self.assertEqual(json.loads((self.root/'namespace/result.json').read_bytes()),value)

    def test_only_verified_freebsd_exfat_uses_fixed_namespace_modification_times(self):
        for system, mount_type, filesystem, fixed in (('FreeBSD', 'fusefs', 'exfat', True),
                                                     ('FreeBSD', 'fusefs', 'ntfs', False),
                                                     ('Darwin', 'exfat', 'exfat', False)):
            with self.subTest(system=system, filesystem=filesystem):
                mount = self.guard.expected | {'system': system, 'filesystem': mount_type}
                journal = self.root / f'namespace-{system}-{filesystem}'
                with (patch('lurker_lab.suites.storage.mounted_identity.platform.system', return_value=system),
                      patch('lurker_lab.suites.storage.mounted_identity.mounted_identity', return_value=mount)):
                    with MountGuard(str(self.mount), mount, os.getuid()) as guard:
                        guard.check_descriptor = self.guard.check_descriptor
                        receipt = run_namespace_phase(guard, self.inputs, 'write', journal, inner_filesystem=filesystem)
                self.assertEqual(receipt['status'], 'PASS')
                self.assertTrue(receipt['protected_unchanged'])
                records = {entry['id']: entry['observation'] for entry in receipt['actions']}
                for action in ('create-file', 'create-child-file', 'rename-file', 'move-file-between-parents'):
                    self.assertEqual(records[action]['mtime_ns'] == FREEBSD_EXFAT_MTIME_NS, fixed)

    def test_rename_failure_keeps_first_failed_prefix_and_unexpected_fixture(self):
        failure=OSError(errno.EIO,'private native error text','/private/error-path')
        with patch.object(NamespaceDirectory,'rename_file',side_effect=failure):
            with self.assertRaises(NamespaceFailure) as caught:self.run_phase()
        value=caught.exception.receipt
        self.assertEqual((value['first_failure'],len(value['actions'])),('rename-file',6))
        self.assertEqual(value['actions'][-1]['errno'],errno.EIO)
        self.assertNotIn('private native error text',json.dumps(value))
        self.assertNotIn('/private/error-path',json.dumps(value))
        self.assertTrue(value['preserve_fixture'])
        namespace=self.mount/value['directory']
        self.assertEqual((namespace/'before.bin').read_bytes(),namespace_bytes())
        self.assertEqual((namespace/'directory.before/child.bin').read_bytes(),namespace_bytes()[::-1])
        self.assertEqual(json.loads((self.root/'namespace/result.json').read_bytes()),value)

    def test_read_failure_after_rename_reports_the_completed_change(self):
        original = NamespaceDirectory.read

        def read(directory, name, *, after_rename=False):
            if name == 'moved.bin':
                raise FileNotFoundError(errno.ENOENT, 'native message', '/private/path')
            return original(directory, name, after_rename=after_rename)

        with patch.object(NamespaceDirectory, 'read', read), self.assertRaises(NamespaceFailure) as caught:
            self.run_phase()
        value = caught.exception.receipt
        self.assertEqual(value['first_failure'], 'move-file-between-parents')
        self.assertEqual(value['actions'][-1]['observation'], {'rename_completed': True, 'old_name_absent': True,
                                                             'operation': 'read-renamed-file', 'native_errno': errno.ENOENT})
        namespace = self.mount / value['directory']
        self.assertFalse((namespace / 'after.bin').exists())
        self.assertEqual((namespace / 'directory.after' / 'moved.bin').read_bytes(), namespace_bytes())

    def test_cross_parent_destination_failure_identifies_the_syscall_and_preserves_errno(self):
        read, syscall = NamespaceDirectory.read, payload_files._read_syscall
        calls = {'lookup': os.stat, 'open': os.open, 'fstat-opened': os.fstat, 'pread': os.pread,
                 'stat-after-read': os.stat, 'fstat-after-read': os.fstat, 'close': os.close}

        def fail(*args, **kwargs):
            if stage == 'close':
                os.close(*args, **kwargs)
            raise FileNotFoundError(errno.ENOENT, 'private error', '/private/path')

        def inject(current, function, *args, **kwargs):
            self.assertIs(function, calls[current])
            return syscall(current, fail if current == stage else function, *args, **kwargs)

        def observe(directory, name, **kwargs):
            if name == 'moved.bin':
                with patch.object(payload_files, '_read_syscall', inject):
                    return read(directory, name, **kwargs)
            return read(directory, name, **kwargs)

        for stage in calls:
            with self.subTest(stage=stage), patch.object(NamespaceDirectory, 'read', observe):
                with self.assertRaises(NamespaceFailure) as caught:
                    run_namespace_phase(self.guard, self.inputs, 'write', self.root / stage)
                receipt = caught.exception.receipt
                self.assertEqual(receipt['first_failure'], 'move-file-between-parents')
                self.assertEqual(receipt['actions'][-1]['observation'], {
                    'rename_completed': True, 'old_name_absent': True, 'operation': 'read-renamed-file',
                    'read_stage': stage, 'native_errno': errno.ENOENT})
                self.assertNotIn('private error', json.dumps(receipt))
                self.assertNotIn('/private/path', json.dumps(receipt))

    def test_corrupt_protected_file_refuses_before_creating_namespace(self):
        (self.mount/PAYLOAD_DIRECTORY/'page.txt').write_bytes(b'corrupt')
        with self.assertRaises(NamespaceFailure) as caught:self.run_phase()
        value=caught.exception.receipt
        self.assertEqual(value['first_failure'],'protected-before')
        self.assertFalse((self.mount/value['directory']).exists())
        self.assertEqual((self.mount/PAYLOAD_DIRECTORY/'page.txt').read_bytes(),b'corrupt')

    def test_changed_protected_mode_is_reported_even_when_all_payload_bytes_match(self):
        original=NamespaceDirectory.rename_self
        def rename_and_change(directory,name):
            result=original(directory,name)
            path=self.mount/PAYLOAD_DIRECTORY/'page.txt';path.chmod(path.stat().st_mode ^ 0o100)
            return result
        with patch.object(NamespaceDirectory,'rename_self',rename_and_change),self.assertRaises(NamespaceFailure) as caught:
            self.run_phase()
        value=caught.exception.receipt
        self.assertEqual((value['first_failure'],len(value['actions'])),('protected-after',13))
        self.assertFalse(value['protected_unchanged'])
        self.assertFalse(value['namespace_directory_remaining'])
        self.assertTrue(value['protected_after']['all_bytes_match'])

    def test_unexpected_namespace_entry_is_preserved_and_blocks_directory_removal(self):
        original=NamespaceDirectory.rename_self
        def rename_and_add(directory,name):
            result=original(directory,name);directory.create('unexpected',b'preserve unknown bytes');return result
        with patch.object(NamespaceDirectory,'rename_self',rename_and_add),self.assertRaises(NamespaceFailure) as caught:
            self.run_phase()
        value=caught.exception.receipt
        self.assertEqual(value['first_failure'],'remove-child-directory')
        self.assertEqual((self.mount/value['directory']/'directory.after/unexpected').read_bytes(),b'preserve unknown bytes')

    def test_journal_replay_does_not_change_the_original_result(self):
        original=self.run_phase()
        with self.assertRaises(FileExistsError):self.run_phase()
        self.assertEqual(json.loads((self.root/'namespace/result.json').read_bytes()),original)

    def test_journal_inside_mount_is_refused_before_creating_it(self):
        with self.assertRaisesRegex(ValueError,'outside the tested mount'):
            run_namespace_phase(self.guard,self.inputs,'write',self.mount/'namespace')
        self.assertFalse((self.mount/'namespace').exists())
