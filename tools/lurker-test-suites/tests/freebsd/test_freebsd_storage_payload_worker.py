"""FreeBSD encrypted payload manifest and supervised worker refusal controls."""

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.storage import storage_payload_worker as control
from lurker_lab.suites.storage.mounted_payload import PayloadFailure


class FreeBSDStoragePayloadControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        token = 'a'*32
        base = '/srv/build/lurker/protected/lab/freebsd-storage-fixtures/' + token
        source = {'device': 1, 'inode': 73, 'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o100600,
                  'links': 1, 'bytes': 536870912}
        mounted = {'system': 'FreeBSD', 'filesystem': 'ufs', 'readonly': False, 'mountpoint': base + '/mnt',
                   'mount_id': 'fsid:1234567812345678', 'source': '/dev/md7.eli',
                   'root': {'device': 71, 'inode': 2, 'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        request = {'schema': 1, 'lock': {'uid': os.getuid(), 'token': token}, 'image': base + '/source/image',
                   'expected_image': source, 'md': 'md7', 'mountpoint': base + '/mnt', 'expected_mount': mounted}
        chain = {'system': 'FreeBSD', 'source': source, 'image': request['image'], 'mount': mounted,
                 'md': {'unit': 'md7'}, 'geli': {'consumer': 'md7', 'path': '/dev/md7.eli', 'bytes': 536866816, 'readonly': False},
                 'geli_node': {'rdevice': 71}, 'ufs2': {'filesystem': 'ufs2', 'mount_id': mounted['mount_id'], 'filesystem_id': 'original'},
                 'profile': {'format': 'geli', 'cipher': 'aes-xts', 'iterations': 600000, 'metadata_checksum_valid': True}}
        self.value = {'schema': 1, 'profile': 'installed-freebsd-storage-v1', 'transaction': token, 'phase': 'write',
                      'uid': os.getuid(), 'gid': os.getgid(), 'sudo': '/usr/local/bin/sudo', 'compiler': '/usr/bin/cc',
                      'inputs': str(self.root / 'inputs'), 'journal': str(self.root / 'journal'),
                      'chain_request': request, 'expected_chain': chain}
        self.path = self.root / 'manifest.json'
        self.enterContext(patch('platform.system', return_value='FreeBSD'))

    def load(self):
        self.path.write_bytes(json.dumps(self.value).encode())
        self.path.chmod(0o600)
        return control.storage_payload_manifest(self.path)

    def response(self, name, chain):
        stdout, stderr = self.root / (name + '-stdout'), self.root / (name + '-stderr')
        stdout.write_bytes(json.dumps(chain).encode())
        stderr.write_bytes(b'')
        return {'exit': 0, 'stdout': {'path': str(stdout)}, 'stderr': {'path': str(stderr)}}

    def test_only_the_assigned_freebsd_source_profile_and_tool_paths_are_admitted(self):
        self.assertEqual(self.load(), self.value)
        original = copy.deepcopy(self.value)
        changes = [lambda v: v.update(compiler='cc'), lambda v: v.update(sudo='/usr/bin/sudo'),
                   lambda v: v['chain_request'].update(md='md07'), lambda v: v['expected_chain']['geli'].update(consumer='md8'),
                   lambda v: v['expected_chain']['geli'].update(readonly=True), lambda v: v['expected_chain']['ufs2'].update(filesystem='tmpfs'),
                   lambda v: v['expected_chain']['profile'].update(metadata_checksum_valid=False),
                   lambda v: v['expected_chain']['geli_node'].update(rdevice=72),
                   lambda v: v['chain_request'].update(image='/dev/md7'),
                   lambda v: v.update(journal='/srv/build/lurker/protected/lab/freebsd-storage-fixtures/' + v['transaction'] + '/output')]
        for change in changes:
            self.value = copy.deepcopy(original)
            change(self.value)
            with self.assertRaises(ValueError): self.load()

    def test_linux_profile_cannot_run_on_freebsd_and_freebsd_cannot_run_on_linux(self):
        with patch('platform.system', return_value='Linux'), self.assertRaises(ValueError): self.load()
        self.value['profile'] = 'installed-linux-storage-v1'
        with self.assertRaises(ValueError): self.load()

    def test_ufs1_payload_refuses_the_ufs2_mount_and_a_mixed_chain(self):
        self.value['profile'] = 'installed-freebsd-ufs1-v1'
        chain = self.value['expected_chain']
        with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/UFS1'):
            self.load()
        chain['ufs1'] = chain.pop('ufs2') | {'filesystem': 'ufs1'}
        self.assertEqual(self.load(), self.value)
        chain['ufs2'] = chain['ufs1'] | {'filesystem': 'ufs2'}
        with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/UFS1'):
            self.load()

    def test_zfs_payload_requires_the_original_pool_and_decrypted_leaf(self):
        self.value['profile'] = 'installed-freebsd-zfs-v1'
        chain = self.value['expected_chain']
        chain.pop('ufs2')
        pool = 'lurker_123_1796970000000000000_0'
        chain['mount'].update(filesystem='zfs', source=pool)
        chain['zfs'] = {'filesystem': 'zfs', 'pool': pool, 'pool_guid': '591', 'filesystem_id': '592',
                        'filesystem_bytes': 520093696, 'vdev': '/dev/md7.eli'}
        self.assertEqual(self.load(), self.value)
        for key, foreign in (('vdev', '/dev/md8.eli'), ('pool', pool + '1'), ('pool_guid', '0')):
            with self.subTest(key=key):
                original = chain['zfs'][key]
                chain['zfs'][key] = foreign
                with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/ZFS'):
                    self.load()
                chain['zfs'][key] = original

    def test_fuse_payload_requires_the_original_provider_with_bounded_filesystem_geometry(self):
        self.value['profile'] = 'installed-freebsd-ntfs-v1'
        chain = self.value['expected_chain']
        chain.pop('ufs2')
        chain['geli']['sector_bytes'] = 4096
        chain['mount'].update(filesystem='fusefs', root=chain['mount']['root'] | {'device': 512})
        chain['ntfs'] = {'filesystem': 'ntfs', 'filesystem_id': '1234567890abcdef', 'sector_bytes': 4096,
                         'filesystem_bytes': 536862720}
        self.assertEqual(self.load(), self.value)
        for key, invalid in (('filesystem_bytes', 536870912), ('sector_bytes', 512), ('filesystem_id', '0' * 16)):
            fact = chain['ntfs'][key]
            chain['ntfs'][key] = invalid
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'FreeBSD GELI/NTFS'):
                self.load()
            chain['ntfs'][key] = fact

    def test_ext4_payload_requires_its_native_mount_and_the_same_provider(self):
        self.value['profile'] = 'installed-freebsd-ext4-v1'
        chain = self.value['expected_chain']
        chain.pop('ufs2')
        chain['mount']['filesystem'] = 'ext2fs'
        chain['ext4'] = {'filesystem': 'ext4', 'filesystem_id': 'fed01234-0000-4000-8000-0123456789ab',
                         'filesystem_bytes': 536866816, 'block_bytes': 4096, 'has_journal': True}
        self.assertEqual(self.load(), self.value)
        for field, bad in (('filesystem_bytes', 536870912), ('filesystem_id', '00000000-0000-0000-0000-000000000000')):
            original = chain['ext4'][field]
            chain['ext4'][field] = bad
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'FreeBSD GELI/EXT4'):
                self.load()
            chain['ext4'][field] = original
        chain['geli_node']['rdevice'] += 1
        with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/EXT4'):
            self.load()

    def test_hammer2_payload_requires_the_data_mount_and_cluster_uuid(self):
        self.value['profile'] = 'installed-freebsd-hammer2-v1'
        chain = self.value['expected_chain']
        chain.pop('ufs2')
        chain['mount'].update(filesystem='hammer2', source='/dev/md7.eli@DATA')
        chain['hammer2'] = {'filesystem': 'hammer2', 'provider_bytes': 536866816,
                            'filesystem_id': 'fed01234-0000-4000-8000-0123456789ab',
                            'cluster_uuid': 'fe000000-0000-4000-8000-0123456789ab'}
        self.assertEqual(self.load(), self.value)
        chain['mount']['source'] = '/dev/md8.eli@DATA'
        with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/HAMMER2'):
            self.load()
        chain['mount']['source'] = '/dev/md7.eli@DATA'
        chain['hammer2']['cluster_uuid'] = '00000000-0000-0000-0000-000000000000'
        with self.assertRaisesRegex(ValueError, 'FreeBSD GELI/HAMMER2'):
            self.load()

    def test_keyfile_payload_uses_the_original_geli_credential_kind_for_both_observations(self):
        self.value['profile'] = 'installed-freebsd-keyfile-v1'
        with self.assertRaises(ValueError):
            self.load()
        self.value['expected_chain']['profile'].update(iterations=-1, kdf='keyfile')
        self.assertEqual(self.load(), self.value)
        response = self.response('native-keyfile', self.value['expected_chain'])
        with patch.object(control, 'load_payload_inputs', return_value={}), \
             patch.object(control, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.15'), \
             patch.object(control.native_probe, 'native_query', side_effect=[response, response]) as query, \
             patch.object(control, 'compile_mount_probe', return_value={'system': 'FreeBSD'}), \
             patch.object(control, 'NativeMountProbe', return_value=Mock()), \
             patch.object(control, 'MountGuard', return_value=MagicMock()), \
             patch.object(control, 'run_payload_phase', return_value={'status': 'PASS'}):
            result = {}
            control.run_storage_payload(self.value, result)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(query.call_count, 2)
        for probe in query.call_args_list:
            self.assertIn("FREEBSD_CREDENTIAL='keyfile'", probe.args[2][-1])

    def test_sqlite_uses_the_same_complete_native_chain_and_preserves_first_failure(self):
        self.value.update(profile='installed-freebsd-sqlite-v1',expected_profile=None)
        self.value.pop('inputs')
        self.assertEqual(self.load(),self.value)
        receipt={'phase':'write','status':'FAIL','first_failure':'sql-wal-mode',
                 'actions':[{'id':'sql-wal-mode','status':'FAIL'}]}
        response=self.response('native-sqlite',self.value['expected_chain'])
        with patch.object(control,'load_payload_inputs',side_effect=AssertionError('SQL has no PDF inputs')), \
             patch.object(control,'freebsd_administrator_python',return_value='/usr/local/bin/python3.12'), \
             patch.object(control.native_probe,'native_query',side_effect=[response,ValueError('later source error')]), \
             patch.object(control,'compile_mount_probe',return_value={'system':'FreeBSD'}), \
             patch.object(control,'NativeMountProbe',return_value=Mock()), \
             patch.object(control,'MountGuard',return_value=MagicMock()), \
             patch('lurker_lab.suites.storage.mounted_sqlite.run_mounted_sqlite',side_effect=PayloadFailure(receipt)):
            result={}
            with self.assertRaises(PayloadFailure):control.run_storage_payload(self.value,result)
        self.assertEqual(result['receipt'],receipt)
        self.assertEqual(result['source_after_error_type'],'ValueError')

    def test_native_probe_runs_as_caller_and_root_receives_only_the_fixed_readonly_observer(self):
        response = self.response('native', self.value['expected_chain'])
        compiled, probe = {'system': 'FreeBSD'}, Mock()
        with patch.object(control, 'load_payload_inputs', return_value={}), \
             patch.object(control, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.15'), \
             patch.object(control.native_probe, 'native_query', side_effect=[response, response]) as query, \
             patch.object(control, 'compile_mount_probe', return_value=compiled) as compile_probe, \
             patch.object(control, 'NativeMountProbe', return_value=probe), \
             patch.object(control, 'MountGuard', return_value=MagicMock()) as guard, \
             patch.object(control, 'run_payload_phase', return_value={'status': 'PASS'}):
            result = {}
            control.run_storage_payload(self.value, result)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(compile_probe.call_args.args[:2], (self.root / 'journal/native-build', '/usr/bin/cc'))
        self.assertEqual(guard.call_args.kwargs, {'probe': probe})
        self.assertEqual(query.call_count, 2)
        argv = query.call_args.args[2]
        self.assertIn('/usr/local/bin/python3.15', argv)
        self.assertIn('def observe_freebsd_storage(', argv[-1])
        self.assertNotIn('mount-probe.so', argv[-1])

    def test_changed_after_io_filesystem_id_is_a_failure_after_preserved_payload_result(self):
        original = self.value['expected_chain']
        changed = copy.deepcopy(original)
        changed['ufs2']['filesystem_id'] = 'foreign'
        responses = [self.response('before', original), self.response('after', changed)]
        with patch.object(control, 'load_payload_inputs', return_value={}), \
             patch.object(control, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.15'), \
             patch.object(control.native_probe, 'native_query', side_effect=responses), \
             patch.object(control, 'compile_mount_probe', return_value={'system': 'FreeBSD'}), \
             patch.object(control, 'NativeMountProbe', return_value=Mock()), \
             patch.object(control, 'MountGuard', return_value=MagicMock()), \
             patch.object(control, 'run_payload_phase', return_value={'status': 'PASS'}):
            result = {}
            with self.assertRaises(ValueError): control.run_storage_payload(self.value, result)
        self.assertEqual(result['receipt'], {'status': 'PASS'})
        self.assertEqual(result['source_after_error_type'], 'ValueError')

    def test_first_payload_failure_survives_a_later_source_observation_failure(self):
        response = self.response('before', self.value['expected_chain'])
        receipt = {'status': 'FAIL', 'first_failure': 'write-bitcoin-pdf'}
        with patch.object(control, 'load_payload_inputs', return_value={}), \
             patch.object(control, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.15'), \
             patch.object(control.native_probe, 'native_query', side_effect=[response, ValueError('fixed after refusal')]), \
             patch.object(control, 'compile_mount_probe', return_value={'system': 'FreeBSD'}), \
             patch.object(control, 'NativeMountProbe', return_value=Mock()), \
             patch.object(control, 'MountGuard', return_value=MagicMock()), \
             patch.object(control, 'run_payload_phase', side_effect=PayloadFailure(receipt)):
            result = {}
            with self.assertRaises(PayloadFailure) as failure: control.run_storage_payload(self.value, result)
        self.assertEqual(failure.exception.receipt, receipt)
        self.assertEqual(result['receipt'], receipt)
        self.assertEqual(result['source_after_error_type'], 'ValueError')
