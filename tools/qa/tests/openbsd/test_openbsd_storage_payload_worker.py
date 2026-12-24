import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites.storage import storage_payload_worker as worker


@unittest.skipIf(os.getuid() == 0, 'requires an ordinary login account')
class OpenBSDStoragePayloadTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        transaction = 'a' * 32
        root = '/srv/build/lurker/protected/lab/openbsd-storage-fixtures/' + transaction
        mount = {'system': 'OpenBSD', 'source': '/dev/sd2a', 'mountpoint': root + '/mnt', 'filesystem': 'ffs',
                 'readonly': False, 'fsid_authority': 'administrator', 'mount_id': 'fsid:0000000000000001',
                 'root': {'device': 1042, 'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        container = {'device': 5, 'inode': 31, 'bytes': 536870912}
        self.chain = {'boot': '123', 'system': 'OpenBSD', 'image': root + '/source/image', 'source': container,
                      'mount': mount, 'mount_flags': ['local', 'synchronous'], 'block_identity': [1, 2, 3, 4, 1042],
                      'vnode': {'unit': 'vnd0', 'authority': 'VNDIOCGET', 'source_device': 5, 'source_inode': 31},
                      'crypto': {'disk': 'sd2', 'member': 'vnd0', 'volume_bytes': 536718336, 'member_bytes': 536870912},
                      'ffs': {'filesystem': 'ufs2', 'id': '00000001:00000002', 'filesystem_bytes': 536600576}}
        self.request = {'schema': 1, 'lock': {'uid': os.getuid(), 'boot': '123'}, 'transaction': transaction,
                        'image': self.chain['image'], 'expected_image': container,
                        'mountpoint': mount['mountpoint'], 'expected_mount': mount}
        self.manifest = {'schema': 1, 'profile': 'installed-openbsd-configured-close-v1', 'transaction': transaction,
                         'phase': 'write', 'uid': os.getuid(), 'gid': os.getgid(), 'sudo': '/usr/local/bin/sudo',
                         'journal': str(self.directory / 'journal'), 'inputs': 'unused-fixture', 'compiler': '/usr/bin/cc',
                         'chain_request': self.request, 'expected_chain': self.chain}

    def test_manifest_refuses_a_different_vnode_or_mount(self):
        path = self.directory / 'manifest.json'
        with patch('platform.system', return_value='OpenBSD'):
            path.write_text(json.dumps(self.manifest))
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
            self.chain['vnode']['source_inode'] += 1
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, 'OpenBSD CRYPTO/FFS'):
                worker.storage_payload_manifest(path)

    def test_ffs1_profile_requires_its_original_crypto_superblock(self):
        self.manifest['profile'] = 'installed-openbsd-ufs1-v1'
        path = self.directory / 'manifest.json'
        with patch('platform.system', return_value='OpenBSD'):
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, 'OpenBSD CRYPTO/FFS'):
                worker.storage_payload_manifest(path)
            self.chain['ffs'].update(filesystem='ufs1', superblock_offset=8192)
            path.write_text(json.dumps(self.manifest))
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
            self.chain['ffs']['superblock_offset'] = 65536
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, 'OpenBSD CRYPTO/FFS'):
                worker.storage_payload_manifest(path)

    def test_crypto_ffs_requires_synchronous_writes(self):
        path = self.directory / 'manifest.json'
        for flags in (['local'], 'asynchronous', ['read-only', 'synchronous']):
            with self.subTest(flags=flags), patch('platform.system', return_value='OpenBSD'):
                self.chain['mount_flags'] = flags
                path.write_text(json.dumps(self.manifest))
                with self.assertRaisesRegex(ValueError, 'OpenBSD CRYPTO/FFS'):
                    worker.storage_payload_manifest(path)

    def test_worker_uses_only_the_original_openbsd_fixture_and_mount_authorities(self):
        requests = []
        mount = self.request['expected_mount']['mountpoint']

        def query(journal, label, argv, **options):
            self.assertEqual(argv[5:12], ['/usr/local/bin/sudo', '-n', '/usr/local/bin/python3.14', '-I', '-S', '-B', '-c'])
            requests.append((argv[12], json.loads(Path(argv[4]).read_text())))
            output, errors = Path(journal) / (label + '.out'), Path(journal) / (label + '.err')
            output.write_text(json.dumps(self.chain if argv[12] == 'fixture-program' else self.chain['mount']))
            errors.touch()
            return {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'path': str(errors)}}

        def probe(compiled, authority):
            self.assertEqual(authority(mount), self.chain['mount'])
            with self.assertRaisesRegex(ValueError, 'original fixture mountpoint'):
                authority('/unassigned')
            return MagicMock()

        with (patch.object(worker, 'load_payload_inputs'),
              patch.object(worker, 'openbsd_administrator_python', return_value='/usr/local/bin/python3.14'),
              patch.object(worker, 'administrator_openbsd_fixture_source', return_value='fixture-program') as source,
              patch.object(worker, 'administrator_mount_source', return_value='mount-program'),
              patch.object(worker.native_probe, 'native_query', side_effect=query),
              patch.object(worker, 'compile_mount_probe', return_value={}),
              patch.object(worker, 'NativeMountProbe', side_effect=probe),
              patch.object(worker, 'MountGuard', return_value=MagicMock()),
              patch.object(worker, 'run_payload_phase', return_value={})):
            result = {}
            worker.run_storage_payload(self.manifest, result)
        source.assert_called_once_with(configured_close=True, filesystem='ufs2')
        expected = {'schema': 1, 'action': 'observe-payload', 'lock': self.request['lock'],
                    'transaction': self.request['transaction'], 'expected_mount': self.chain['mount']}
        self.assertEqual(requests, [('mount-program', {'schema': 1, 'lock': self.request['lock'], 'path': mount}),
                                    ('fixture-program', expected), ('fixture-program', expected)])
        self.assertEqual(result['status'], 'PASS')
