from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.macos import macos_recovery as recovery


class MacRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.observation_root = self.root / 'recovery/macos'
        self.round = 'pilot-test'
        host = Mock()
        host.resolved_roots.return_value = {'source_root': '/lab/source', 'result_root': '/lab/results', 'work_root': '/lab/work'}
        self.site = SimpleNamespace(hosts={'macos': host})
        self.owner = {'schema': 1, 'token': 'a' * 32, 'operation': self.round, 'machine': 'machine',
                      'boot': 'boot', 'uid': 501, 'host_id': 'macos'}
        self.identity = Mock(home='/lab', machine='machine', boot='boot', uid=501, sudo='/usr/bin/sudo')
        self.request = {'token': self.owner['token'], 'round': self.round, 'identity': {'os': 'Darwin'},
                        'python': '/lab/python'}
        self.identity.record.return_value = self.request['identity']
        self.terminal = {'bundle': '/lab/results/pilot-test/macos/bundle', 'manifest_sha256': 'c' * 64}
        build_process = {'pid': 100, 'signature': 'build-start'}
        self.original = (self.request, 'b' * 64, self.terminal, {'boot_ids': ['boot'], 'login_uid': 501},
                         PurePosixPath('/lab/work/qualification/pilot-test'), 'd' * 64, 'e' * 32, build_process)
        self.native = {'schema': 1, 'terminal': self.terminal, 'native_resources_absent': True,
                       'births': {'build': build_process}}
        self.ssh = Mock()

        def run(argv, **kwargs):
            value = self.owner if argv[2] == '/bin/cat' else self.native
            return SimpleNamespace(stdout=json_bytes(value), stderr=b'')

        self.ssh.run.side_effect = run
        self.lock = Mock()
        self.lock.inspect.side_effect = [self.owner, self.owner, None]
        self.enterContext(patch.object(recovery, 'verify_archive'))
        self.enterContext(patch.object(recovery, 'round_host', return_value=host))
        self.enterContext(patch.object(recovery, 'original_round', return_value=self.original))
        self.enterContext(patch.object(recovery, 'SSH', return_value=self.ssh))
        self.enterContext(patch.object(recovery, 'identify', return_value=self.identity))
        self.enterContext(patch.object(recovery, 'HostLock', return_value=self.lock))

    def test_proof_is_saved_before_releasing_the_original_lock(self):
        def release():
            self.assertEqual(read_json(self.observation_root / 'original-owner.json'), self.owner)
            self.assertEqual(read_json(self.observation_root / 'proof.json')['observed'], self.native)

        self.lock.release.side_effect = release
        result = recovery.recover_macos(self.root, self.site)
        self.assertIs(result['released'], True)
        self.assertEqual(result, read_json(self.observation_root / 'released.json'))
        self.assertEqual(recovery.recover_macos(self.root, self.site), result)
        self.lock.release.assert_called_once()

    def test_different_owner_blocks_before_native_backup_or_release(self):
        self.lock.inspect.side_effect = [self.owner | {'token': 'f' * 32}]
        with self.assertRaisesRegex(ValueError, 'different operation'):
            recovery.recover_macos(self.root, self.site)
        self.ssh.run.assert_not_called()
        self.lock.release.assert_not_called()

    def test_incomplete_native_observation_prevents_release(self):
        self.native['native_resources_absent'] = False
        with self.assertRaisesRegex(ValueError, 'native Mac observations'):
            recovery.recover_macos(self.root, self.site)
        self.lock.release.assert_not_called()

    def test_reconnect_can_confirm_release_after_saved_original_proof(self):
        self.lock.release.side_effect = OSError('inert interruption after remote release')
        with self.assertRaisesRegex(OSError, 'interruption'):
            recovery.recover_macos(self.root, self.site)
        self.lock.inspect.side_effect = [None]
        result = recovery.recover_macos(self.root, self.site)
        self.assertIs(result['released'], True)
        self.lock.release.assert_called_once()

    def test_absent_lock_without_saved_original_proof_cannot_claim_release(self):
        self.lock.inspect.side_effect = [None]
        with self.assertRaises(FileNotFoundError):
            recovery.recover_macos(self.root, self.site)
        self.lock.release.assert_not_called()
