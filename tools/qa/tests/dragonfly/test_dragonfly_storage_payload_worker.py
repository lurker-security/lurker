import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites.storage import storage_payload_worker as worker
from lurker_lab.suites.dragonfly import dragonfly_mount
from lurker_lab.suites.storage.storage_payload_profile import DRAGONFLY_CONFIGURED_CLOSE


class DragonFlyStoragePayloadWorkerTests(unittest.TestCase):
    def test_veracrypt_statfs_authority_accepts_only_the_assigned_hammer2_mount(self):
        owner = {'host_id': 'dragonflybsd', 'uid': 1300}
        path = '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt'
        request = {'schema': 1, 'lock': owner, 'path': path}
        observed = {'root': {'uid': 1300}, 'source': '/dev/mapper/lurker_vc_80_111_1@DATA',
                    'filesystem': 'hammer2', 'readonly': False}
        with (patch.object(dragonfly_mount, 'guard_owner', side_effect=lambda lock: lock),
              patch.object(dragonfly_mount, 'read_dragonfly_mount', return_value=observed) as native):
            self.assertEqual(dragonfly_mount.observe_dragonfly_veracrypt_mount(request), observed)
            native.assert_called_once_with(path)
            for foreign in ('/tmp/foreign/mnt', '/tmp/lurker-v01-abcdefgh/mnt', '/tmp/lurker/lurker-v01-abcdefgh/mnt'):
                with self.subTest(foreign=foreign), self.assertRaisesRegex(ValueError, 'assigned native fixture'):
                    dragonfly_mount.observe_dragonfly_veracrypt_mount(request | {'path': foreign})
            assigned = request | {'path': path.replace('v01', 'y02')}
            with self.assertRaisesRegex(ValueError, 'assigned native fixture'):
                dragonfly_mount.observe_dragonfly_veracrypt_mount(assigned)
            self.assertEqual(dragonfly_mount.observe_dragonfly_veracrypt_mount(assigned, case_id='Y02'), observed)
            observed['source'] = '/dev/mapper/lurker_luks1_80_111_1'
            with self.assertRaisesRegex(ValueError, 'original login-user VeraCrypt'):
                dragonfly_mount.observe_dragonfly_veracrypt_mount(request)
        for case_id in ('Y02', 'V01'):
            source = dragonfly_mount.administrator_dragonfly_mount_source(veracrypt=True, case_id=case_id)
            compile(source, 'VeraCrypt statfs', 'exec')
            self.assertIn(f'load_json(raw), case_id={case_id!r}', source)

    def test_veracrypt_alternate_statfs_requires_the_writable_v01_mapper(self):
        owner = {'host_id': 'dragonflybsd', 'uid': 1300}
        request = {'schema': 1, 'lock': owner, 'path': '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt'}
        observed = {'root': {'uid': 1300}, 'source': '/dev/mapper/lurker_vc_80_111_1',
                    'filesystem': 'msdos', 'readonly': False}
        for option, native_type in (('fat32', 'msdos'), ('ufs1', 'ufs')):
            observation = observed | {'filesystem': native_type}
            with (self.subTest(option=option), patch.object(dragonfly_mount, 'guard_owner', return_value=owner),
                  patch.object(dragonfly_mount, 'read_dragonfly_mount', return_value=observation) as native):
                self.assertEqual(dragonfly_mount.observe_dragonfly_veracrypt_mount(request, case_id='V01', filesystem=option),
                                 observation)
                with self.assertRaises(ValueError):
                    dragonfly_mount.observe_dragonfly_veracrypt_mount(request, case_id='V01')
                for change in ({'readonly': True}, {'source': observed['source'] + '@DATA'}, {'filesystem': 'hammer2'}):
                    native.return_value = observation | change
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        dragonfly_mount.observe_dragonfly_veracrypt_mount(request, case_id='V01', filesystem=option)
            with self.assertRaises(ValueError):
                dragonfly_mount.administrator_dragonfly_mount_source(veracrypt=True, case_id='Y02', filesystem=option)
            source = dragonfly_mount.administrator_dragonfly_mount_source(veracrypt=True, case_id='V01', filesystem=option)
            compile(source, 'VeraCrypt alternate statfs', 'exec')
            self.assertIn(f"load_json(raw), case_id='V01', filesystem={option!r}", source)

    def test_luks1_hammer2_statfs_identifies_only_the_original_data_pfs(self):
        transaction = 'd' * 32
        request = {'schema': 1, 'lock': {'uid': 1300}, 'transaction': transaction,
                   'path': f'{dragonfly_mount.DRAGONFLY_FIXTURE_BASE}/{transaction}/mnt'}
        observed = {'root': {'uid': 1300}, 'source': '/dev/mapper/lurker_luks1_80_111_1@DATA',
                    'filesystem': 'hammer2', 'readonly': False}
        with (patch.object(dragonfly_mount, 'guard_owner', return_value=request['lock']),
              patch.object(dragonfly_mount, 'read_dragonfly_mount', return_value=observed) as native):
            self.assertEqual(dragonfly_mount.observe_dragonfly_mount(request, filesystem='hammer2'), observed)
            with self.assertRaises(ValueError):
                dragonfly_mount.observe_dragonfly_mount(request)
            native.return_value = observed | {'source': observed['source'].replace('@DATA', '@BOOT')}
            with self.assertRaises(ValueError):
                dragonfly_mount.observe_dragonfly_mount(request, filesystem='hammer2')
        source = dragonfly_mount.administrator_dragonfly_mount_source(filesystem='hammer2')
        compile(source, 'LUKS1 HAMMER2 statfs', 'exec')
        self.assertIn("load_json(raw), filesystem='hammer2'", source)

    def test_luks1_fuse_mount_requires_a_label_for_the_encrypted_mapper(self):
        transaction = 'e' * 32
        request = {'schema': 1, 'lock': {'uid': 1300}, 'transaction': transaction,
                   'path': f'{dragonfly_mount.DRAGONFLY_FIXTURE_BASE}/{transaction}/mnt'}
        mount = {'root': {'uid': 1300}, 'source': '/var/run/lurker-run/0/bsd/fuse-lurker_luks1_80_111_1',
                 'filesystem': 'fuse', 'readonly': False}
        with (patch.object(dragonfly_mount, 'guard_owner', return_value=request['lock']),
              patch.object(dragonfly_mount, 'read_dragonfly_mount', return_value=mount) as native):
            for filesystem in ('ext4', 'ntfs', 'exfat'):
                with self.subTest(filesystem=filesystem):
                    native.return_value = mount
                    self.assertEqual(dragonfly_mount.observe_dragonfly_mount(request, filesystem=filesystem), mount)
                    native.return_value = mount | {'source': '/dev/fuse'}
                    with self.assertRaisesRegex(ValueError, 'original writable LUKS1 mount'):
                        dragonfly_mount.observe_dragonfly_mount(request, filesystem=filesystem)

    def test_configured_close_payload_rechecks_its_exact_mount_and_original_source_chain(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        transaction = 'e' * 32
        path = '/srv/build/lurker/protected/lab/dfly-storage/' + transaction + '/mnt'
        mount = {'system': 'DragonFly', 'mountpoint': path, 'filesystem': 'ufs', 'readonly': False,
                 'root': {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        chain = {'system': 'DragonFly', 'mount': mount, 'filesystem': {'filesystem': 'ufs1'}}
        owner = {'uid': os.getuid()}
        manifest = {'profile': DRAGONFLY_CONFIGURED_CLOSE, 'phase': 'write', 'journal': str(directory / 'journal'),
                    'inputs': 'fixture', 'compiler': '/usr/bin/cc', 'sudo': '/usr/local/bin/sudo',
                    'chain_request': {'schema': 1, 'lock': owner, 'transaction': transaction,
                                      'expected_mount': mount, 'mountpoint': path}, 'expected_chain': chain}
        requests = []

        def query(journal, label, argv, **options):
            requests.append((argv[12], json.loads(Path(argv[4]).read_text())))
            output, errors = Path(journal) / (label + '.out'), Path(journal) / (label + '.err')
            output.write_text(json.dumps(chain if argv[12] == 'fixture-program' else mount))
            errors.touch()
            return {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'path': str(errors)}}

        def probe(compiled, *, dragonfly_authority):
            self.assertEqual(dragonfly_authority(path), mount)
            with self.assertRaisesRegex(ValueError, 'original fixture mountpoint'):
                dragonfly_authority('/unassigned')
            return MagicMock()

        with (patch.object(worker, 'load_payload_inputs'),
              patch.object(worker, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.12'),
              patch.object(worker, 'administrator_dragonfly_fixture_source', return_value='fixture-program') as source,
              patch.object(worker, 'administrator_dragonfly_mount_source', return_value='mount-program'),
              patch.object(worker.native_probe, 'native_query', side_effect=query),
              patch.object(worker, 'compile_mount_probe', return_value={}),
              patch.object(worker, 'NativeMountProbe', side_effect=probe),
              patch.object(worker, 'MountGuard', return_value=MagicMock()),
              patch.object(worker, 'run_payload_phase', return_value={})):
            result = {}
            worker.run_storage_payload(manifest, result)
        source.assert_called_once_with(configured_close=True, filesystem='ufs1')
        expected = {'schema': 1, 'lock': owner, 'transaction': transaction, 'action': 'observe-payload', 'expected_mount': mount}
        self.assertEqual(requests, [('mount-program', {'schema': 1, 'lock': owner, 'transaction': transaction, 'path': path}),
                                    ('fixture-program', expected), ('fixture-program', expected)])
        self.assertEqual(result['status'], 'PASS')
