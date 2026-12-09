"""FreeBSD installed lifecycle orchestration controls with mocked native boundaries."""

import os
from unittest.mock import Mock, patch
import unittest

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.freebsd_storage_smoke import freebsd_backend_matches, freebsd_storage_smoke
from lurker_lab.suites.storage_recipe import storage_smoke_recipe


class FreeBSDStorageSmokeControls(unittest.TestCase):
    def base(self, method, *args, **kwargs):
        from test_storage_smoke import StorageSmokeOrchestrationControls
        return getattr(StorageSmokeOrchestrationControls, method)(self, *args, **kwargs)

    def setUp(self):
        self.base('setUp')
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.identity.host_id, self.identity.system = 'freebsd', 'FreeBSD'
        self.identity.sudo = '/usr/local/bin/sudo'
        self.enterContext(patch('lurker_lab.suites.storage_cli_frontend.administrator_file',
                               return_value=('/usr/local/bin/sudo', 'f'*64)))
        self.owner['host_id'] = 'freebsd'
        self.enterContext(patch('lurker_lab.suites.storage_smoke.FreeBSDStorageFixture', side_effect=self.fixture))
        self.profile = {'format': 'geli', 'version': 7, 'flags': 512, 'autoresize': True, 'cipher': 'aes-xts', 'key_bits': 256,
                        'sector_bytes': 4096, 'provider_bytes': 536870912, 'metadata_sector_bytes': 512, 'kdf': 'pbkdf2',
                        'iterations': 600000, 'keyslots': 1, 'metadata_checksum_valid': True, 'checksum_algorithm': 'md5',
                        'invocation_policy_proven': False}

    def admit_cli(self, case, state):
        case.check('installed-artifact-match', True)
        return '/usr/local/libexec/lurker/lurker'

    def admit_helper(self, case, state):
        self.admit_cli(case, state)
        case.check('installed-helper-admitted', True)
        return '/usr/local/libexec/lurker/lurker-helper'

    def prepare_inputs(self, *args): return self.base('prepare_inputs', *args)
    def payload(self, *args): return self.base('payload', *args)
    def command(self, *args): return self.base('command', *args)

    def make_case(self, identifier):
        with patch('test_storage_smoke.storage_smoke_recipe', side_effect=lambda host, name: storage_smoke_recipe('freebsd', name)):
            return self.base('make_case', identifier)

    def fixture(self, case, inputs, identity, environment, owner):
        native = self.base('fixture', case, inputs, identity, environment, owner)
        original = native.call.side_effect
        def observe(action, **kwargs):
            result = original(action, **kwargs)
            claim = native.claim
            if action == 'bind-source': claim['profile'] = self.profile
            if action.startswith('observe-open-'):
                source = claim['source']
                mounted = {'filesystem': 'ufs', 'mountpoint': claim['mountpoint'], 'readonly': False,
                           'source': '/dev/md7.eli', 'mount_id': 'fsid:1234567812345678', 'fsid_authority': 'descriptor',
                           'root': {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700, 'device': 71}}
                native.state['current_chain'] = {'system': 'FreeBSD', 'boot': identity.boot, 'image': claim['image'],
                    'source': source, 'profile': claim['profile'], 'mount': mounted,
                    'md': {'unit': 'md7', 'path': '/dev/md7', 'bytes': 536870912, 'sector_bytes': 512, 'readonly': False,
                           'identity_authority': 'geom-md-vnode-ident', 'source_device': source['device'],
                           'source_inode': source['inode'] + (1 if self.bad_chain else 0)},
                    'geli': {'consumer': 'md7', 'provider': 'md7.eli', 'path': '/dev/md7.eli', 'bytes': 536866816,
                             'sector_bytes': 4096, 'readonly': False}, 'geli_node': {'rdevice': 71},
                    'ufs2': {'filesystem': 'ufs2', 'bytes': 536866816, 'mount_id': mounted['mount_id']}}
            if action.startswith('observe-close-'):
                native.state['release'] = {'kernel_mds': 0, 'process_references': 0}
            return result
        native.call = Mock(side_effect=observe)
        return native

    def run_case(self, case):
        return freebsd_storage_smoke(case, self.inputs, self.identity, {}, self.root / 'archive', self.owner)

    def test_cli_and_helper_run_all_three_cycles_and_every_payload_assertion(self):
        for identifier in ('S03', 'S04'):
            self.frontend_calls.clear()
            self.payload_calls.clear()
            case = self.make_case(identifier)
            self.run_case(case)
            self.assertEqual(self.frontend_calls, ['create', 'open-write', 'close-write', 'open-append', 'close-append', 'open-verify', 'close-verify'])
            self.assertEqual(self.payload_calls, ['write', 'namespace', 'append', 'verify'])
            self.assertEqual([step['id'] for step in case.steps], [step['id'] for step in case.recipe['assertions']])
            self.assertEqual((case.status, case.cleanup), ('PASS', 'clean'))

    def test_wrong_md_source_stops_payload_and_uses_one_original_normal_close(self):
        case = self.make_case('S03')
        self.bad_chain = True
        with self.assertRaises(CaseFailed): self.run_case(case)
        self.assertEqual(case.steps[-1]['id'], 'open-write-source-chain-match')
        self.assertEqual(self.payload_calls, [])
        self.assertEqual(self.frontend_calls, ['create', 'open-write', 'cleanup-close-write'])

    def test_payload_failure_is_preserved_after_normal_close_and_retirement(self):
        case = self.make_case('S04')
        self.bad_payload = True
        with self.assertRaises(CaseFailed): self.run_case(case)
        self.assertEqual(case.steps[-1]['id'], 'payload-write-write-transformer-pdf')
        self.assertEqual((case.status, case.cleanup), ('FAIL', 'clean'))
        self.assertEqual(self.frontend_calls, ['create', 'open-write', 'cleanup-close-write'])

    def test_failed_original_close_is_not_replayed_or_retired(self):
        case = self.make_case('S04')
        self.bad_command = 'close-write'
        with self.assertRaises(CaseFailed): self.run_case(case)
        self.assertEqual(case.steps[-1]['id'], 'close-write-exit')
        self.assertEqual(case.cleanup, 'retained')
        self.assertEqual(self.frontend_calls, ['create', 'open-write', 'close-write'])
        self.assertNotIn('retire', self.native_calls)

    def test_profile_must_include_exact_metadata_fields_and_types(self):
        self.assertTrue(freebsd_backend_matches(self.profile))
        for change in ({'keyslots': True}, {'flags': 0}, {'iterations': 500000}, {'invocation_policy_proven': True}, {'extra': 1}):
            self.assertFalse(freebsd_backend_matches(self.profile | change))
