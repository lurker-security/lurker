import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux import linux_userspace_mount as mounts
from lurker_lab.suites.linux import linux_userspace_veracrypt as vault


class PrivateMountTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = root / 'volume-1'
        self.directory.mkdir(mode=0o700)
        self.uid = os.getuid()
        self.vault = SimpleNamespace(runtime=root, target=root / 'target', source=root / 'image',
                                     original={'device': 5, 'inode': 8}, identity=SimpleNamespace(uid=self.uid))
        self.process = self.enterContext(patch.object(mounts, 'linux_process_stat',
                                                      return_value={'start_ticks': 909, 'state': 'S'}))

    def fixture(self, backend='luks', filesystem='ext4', driver='ext4'):
        provider, raw, name = {'luks': ('luks2_v1', 'raw', 'lurker-luks'),
                               'luks1': ('luks1_v1', 'raw', 'lurker-luks'),
                               'veracrypt': ('veracrypt4', 'raw/.veracrypt_aux_mnt1', 'veracrypt')}[backend]
        self.vault.provider = mounts.PROVIDERS[backend]
        self.vault.filesystem_name = filesystem
        self.session = {'provider': provider, 'version': 2, 'source': str(self.vault.source),
                        'source_device': 5, 'source_inode': 8, 'mountpoint': str(self.vault.target),
                        'owner_uid': self.uid, 'filesystem': driver, 'created_mountpoint': False,
                        'process': {'pid': 17, 'start_time': 909}, 'readonly': False,
                        'raw_mount_id': 44, 'filesystem_mount_id': 45}
        if backend != 'veracrypt':
            self.session['crypto_process'] = {'pid': 18, 'start_time': 909}
            self.record('crypto-mount', b'44\n')
            self.record('crypto-ready', b'ready\n')
        self.rows = [{'id': number, 'mountpoint': str(path), 'root': '/', 'filesystem': 'fuse.' + source,
                      'source': source, 'options': ['rw', 'nosuid', 'nodev'],
                      'super_options': ['rw', f'user_id={self.uid}']}
                     for number, path, source in ((44, self.directory / raw, name), (45, self.vault.target, 'lurker-fs'))]

    def record(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        path.chmod(0o600)

    def observe(self):
        self.record('session.json', json.dumps(self.session).encode())
        return mounts.login_session(self.vault, self.rows)

    def test_session_matches_the_provider_and_the_native_filesystem(self):
        for backend in ('veracrypt', 'luks1', 'luks'):
            for fs, native in (('xfs', 'xfs'), ('fat32', 'vfat'), ('ntfs', 'ntfs3')):
                with self.subTest(backend=backend, fs=fs):
                    self.fixture(backend, fs, native)
                    session = self.observe()
                    self.assertEqual(session['raw_directory'], self.rows[0]['mountpoint'])
                    self.assertEqual((session['mount_id'], session['raw_mount_id']), (45, 44))
                    self.assertEqual(len(session['workers']), 1 if backend == 'veracrypt' else 2)

    def test_changed_session_or_reused_worker_fails(self):
        for key, value in (('owner_uid', self.uid + 1), ('version', 1), ('provider', 'luks1_v1'),
                           ('source_inode', 4), ('readonly', True), ('raw_mount_id', 45),
                           ('filesystem', 'exfat'), ('crypto_process', {'pid': 18, 'start_time': 910})):
            self.fixture()
            self.session[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.observe()
        self.fixture()
        self.process.side_effect = ProcessLookupError
        with self.assertRaises(ValueError):
            self.observe()

    def test_only_the_case_source_inode_or_mount_point_can_conflict(self):
        self.fixture()
        other = self.vault.runtime / 'volume-other'
        other.mkdir(mode=0o700)
        path = other / 'session.json'
        path.touch(mode=0o600)
        foreign = dict(self.session, source='/other/image', source_inode=97, mountpoint='/other/point')
        path.write_text(json.dumps(foreign))
        self.assertEqual(self.observe()['mount_id'], 45)
        for key in ('source', 'source_inode', 'mountpoint'):
            path.write_text(json.dumps(foreign | {key: self.session[key]}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.observe()

    def test_mismatched_luks_receipt_or_untrusted_mount_fails(self):
        for name, value in (('crypto-ready', b'error\n'), ('crypto-mount', b'42\n')):
            self.fixture()
            self.record(name, value)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.observe()
        for layer in (0, 1):
            for key, value in (('source', 'other'), ('mountpoint', '/unknown'), ('filesystem', 'fuse'),
                               ('root', '/subtree'), ('options', ['ro', 'nodev', 'nosuid']),
                               ('super_options', ['rw', 'allow_other', f'user_id={self.uid}'])):
                self.fixture()
                self.rows[layer][key] = value
                with self.subTest(layer=layer, field=key), self.assertRaises(ValueError):
                    self.observe()

    def test_release_requires_original_workers_to_exit(self):
        self.fixture()
        state = Mock(before={'valid': True}, session=self.observe(), runtime_base=self.vault.runtime,
                     original=self.vault.original, source=self.vault.source, target=self.vault.target)
        state.inventory.return_value = state.before
        with patch.object(vault, 'no_private_sessions', return_value=True):
            self.assertFalse(vault.UserspaceVault.read_release(state, 'open'))
            self.process.return_value = {'start_ticks': 910, 'state': 'S'}
            self.assertTrue(vault.UserspaceVault.read_release(state, 'closed'))
            self.assertIsNone(state.session)
