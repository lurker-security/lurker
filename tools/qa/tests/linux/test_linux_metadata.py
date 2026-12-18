import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.linux.linux_metadata import exercise_metadata
from lurker_lab.suites.linux.linux_metadata_recipe import linux_metadata_recipe
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_candidates import qualification_candidates
from lurker_lab.suites.planning.qualification_scope import metadata_scope_keys
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY


class LinuxMetadataControls(unittest.TestCase):
    def test_linux_selection_covers_every_luks_cipher_and_credential_key(self):
        registry = {host: supported_operations(host) for host in LINUX}
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, registry, suite='linux-luks-metadata')
        expected = {key for host in LINUX for key in metadata_scope_keys(host) if key.split('/')[2] in ('luks', 'luks1')}
        self.assertEqual(catalog['kind'], 'luks-metadata-pilot')
        actual = [row['key'] for row in rows if row['id'] == 'V09']
        self.assertEqual(len(actual), 72)
        self.assertEqual(set(actual), expected)

    def test_veracrypt_registration_covers_every_linux_cipher_credential_and_mode(self):
        from lurker_lab.common.inventory import HOST_IDS

        registry = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, registry, suite='linux-veracrypt-metadata')
        expected = {key for host in LINUX for key in metadata_scope_keys(host)
                    if '/veracrypt/btrfs/inner/file/' in key}
        self.assertEqual(catalog['kind'], 'veracrypt-metadata-pilot')
        actual = [row['key'] for row in rows if row['id'] == 'V09']
        self.assertEqual(len(actual), 72)
        self.assertEqual(set(actual), expected)
        _, qualification = qualification_candidates('1' * 64, registry)
        self.assertTrue(expected <= {row['key'] for row in qualification})

    def make_case(self, credential, backend='luks1', privilege='mixed'):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.binary, self.cryptsetup = '/usr/lib/lurker/bin/lurker', '/usr/bin/cryptsetup'
        self.recipe = linux_metadata_recipe('debian', backend, 'twofish', credential, privilege)
        case = Mock(work=root, recipe=self.recipe)

        def check(name, value, **_details):
            expected = next(item['expected'] for item in self.recipe['assertions'] if item['id'] == name)
            if value != expected:
                raise CaseFailed(name)

        case.check.side_effect = check
        for operation in (case.private_operation, case.private_terminal_operation):
            operation.return_value = {'status': 'completed', 'protocol_valid': True, 'exit': 0, 'argv': [],
                                      'duration_ms': 1, 'published_log': 'logs/operation.log'}
        self.image = str(root / 'source' / 'image')
        claim = {'source': None, 'image': self.image, 'mountpoint': str(root / 'mount'),
                 'source_parent': str(root / 'source'), 'source_parent_identity': object(), 'mountpoint_identity': object()}
        self.header = ({'format': 'tcrypt', 'payload_bytes': 536608768} if backend == 'veracrypt'
                       else {'format': 'luks1', 'cipher': 'twofish-xts-plain64', 'key_bits': 512, 'keyslots': 1})
        bound = {'claim': claim | {'source': {'inode': 1}, 'profile': self.header},
                 'state': {'status': 'closed', 'next_phase': 0, 'release': {'kernel_loops': 0, 'process_references': 0}}}
        fixture = SimpleNamespace(identity=SimpleNamespace(host_id='debian'), environment={'TMPDIR': root / 'tmp'},
                                  owner={'host_id': 'debian', 'uid': os.getuid()},
                                  call=Mock(side_effect=({'claim': claim}, bound, bound)))
        module = 'lurker_lab.suites.linux.linux_metadata.'
        self.enterContext(patch(module + 'storage_leaf_matches', return_value=True))
        self.enterContext(patch(module + 'linux_installed_lease_tools', return_value={'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}))
        self.enterContext(patch(module + 'installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}))
        return case, fixture

    def exercise(self, credential, case, fixture):
        exercise_metadata(case, object(), fixture, self.binary, self.cryptsetup, {},
                          self.recipe['parameters']['metadata_profile'], credential)

    def test_keyfile_is_used_unchanged_for_installed_create_and_native_authentication(self):
        case, fixture = self.make_case('keyfile')
        self.exercise('keyfile', case, fixture)
        create, authenticate = (call.args[1] for call in case.private_operation.call_args_list)
        key = str(case.work / 'payload' / 'credential.bin')
        self.assertEqual(create, [self.binary, 'create', '--method', 'luks1', '--cipher', 'twofish', '--key-file', key, self.image, '--size=512MiB'])
        self.assertEqual(authenticate[-3:], ['--key-file', key, self.image])
        self.assertIn('--test-passphrase', authenticate)
        case.private_terminal_operation.assert_not_called()
        self.assertEqual([call.args[0] for call in fixture.call.call_args_list], ['prepare', 'bind-source', 'verify-closed'])

    @unittest.skipIf(os.getuid() == 0, 'native prompt context requires a login user')
    def test_passphrase_uses_the_frozen_profile_and_same_hidden_credential_for_native_authentication(self):
        case, fixture = self.make_case('passphrase')
        self.exercise('passphrase', case, fixture)
        create, authenticate = case.private_terminal_operation.call_args_list
        self.assertEqual(create.kwargs['storage_context']['create_profile'], {'backend': 'luks1', 'cipher': 'twofish'})
        self.assertEqual(create.args[5], ['linux-format', 'linux-verify', 'linux-initialize'])
        self.assertEqual(authenticate.args[5], ['Enter passphrase for ' + self.image + ': '])
        self.assertEqual(create.args[6], authenticate.args[6] * 3)
        self.assertNotIn(authenticate.args[6][0].decode(), str(case.add_evidence.call_args_list))

    def test_another_native_cipher_cannot_pass_the_authentication_gate(self):
        case, fixture = self.make_case('keyfile')
        self.header['cipher'] = 'aes-xts-plain64'
        with self.assertRaisesRegex(CaseFailed, 'metadata-header-matches'):
            self.exercise('keyfile', case, fixture)
        case.private_operation.assert_called_once()

    def test_veracrypt_authenticates_the_original_keyfile_without_opening_a_mapper(self):
        case, fixture = self.make_case('keyfile', 'veracrypt')
        case.private_terminal_operation.return_value['tcrypt_header'] = expected_tcrypt_header('twofish')
        with patch('lurker_lab.suites.linux.linux_metadata.closed_ciphertext_digest', side_effect=['a'*64, 'a'*64]):
            self.exercise('keyfile', case, fixture)
        create = case.private_operation.call_args.args[1]
        authentication = case.private_terminal_operation.call_args
        keyfile = case.work / 'payload' / 'credential.bin'
        self.assertEqual((len(keyfile.read_bytes()), keyfile.read_bytes()[:2]), (32, b'\x00\x0a'))
        self.assertEqual(create, [self.binary, 'create', '--mode', 'privileged', '--method', 'veracrypt', '--cipher', 'twofish',
                                  '--key-file', str(keyfile), self.image, '--size=512MiB'])
        self.assertEqual(authentication.args[1],
                         [self.cryptsetup, 'tcryptDump', '--veracrypt', '--batch-mode', '--key-file', str(keyfile), self.image])
        self.assertEqual(authentication.args[5:], (['Enter passphrase for ' + self.image + ': '], [b'']))
        self.assertEqual(authentication.kwargs['output_profile'], 'tcrypt-header')
        self.assertEqual(authentication.kwargs['credential_mode'], PASSPHRASE_ENTRY)
        self.assertEqual([call.args[0] for call in fixture.call.call_args_list], ['prepare', 'bind-source', 'verify-closed'])

    def test_veracrypt_retains_a_changed_ciphertext_image(self):
        case, fixture = self.make_case('keyfile', 'veracrypt')
        case.private_terminal_operation.return_value['tcrypt_header'] = expected_tcrypt_header('twofish')
        with patch('lurker_lab.suites.linux.linux_metadata.closed_ciphertext_digest', side_effect=['a'*64, 'b'*64]):
            with self.assertRaisesRegex(CaseFailed, 'metadata-closed-source-preserved'):
                self.exercise('keyfile', case, fixture)
        self.assertTrue(fixture.uncertain)

    def test_login_user_veracrypt_sends_the_same_passphrase_to_create_and_read(self):
        from lurker_lab.suites.worker import required_capabilities

        case, fixture = self.make_case('passphrase', 'veracrypt', 'login-user')
        case.private_terminal_operation.return_value['tcrypt_header'] = expected_tcrypt_header('twofish')
        self.assertEqual(required_capabilities(case.recipe), {'fuse.device-access', 'kernel.module.fuse'})
        namespace = 'lurker_lab.suites.linux.linux_metadata.'
        with (patch(namespace + 'closed_ciphertext_digest', return_value='a'*64),
              patch(namespace + 'no_private_sessions', return_value=True) as empty):
            self.exercise('passphrase', case, fixture)
        empty.assert_called_once_with(fixture.environment['TMPDIR'])
        create, read = case.private_terminal_operation.call_args_list
        self.assertEqual(create.args[1], [self.binary, 'create', '--mode', 'unprivileged', '--method', 'veracrypt',
                                          '--cipher', 'twofish', self.image, '--size=512MiB'])
        self.assertEqual(create.args[5], ['Passphrase: ', 'Confirm passphrase: '])
        self.assertEqual(read.args[1], [self.cryptsetup, 'tcryptDump', '--veracrypt', '--batch-mode', self.image])
        self.assertEqual(create.args[6], read.args[6] * 2)
        self.assertNotIn(read.args[6][0].decode(), str(case.add_evidence.call_args_list))

    @unittest.skipIf(os.getuid() == 0, 'native prompt context requires a login user')
    def test_mixed_veracrypt_binds_the_native_prompt_sequence_to_its_original_stage(self):
        case, fixture = self.make_case('passphrase', 'veracrypt')
        case.private_terminal_operation.return_value['tcrypt_header'] = expected_tcrypt_header('twofish')
        with patch('lurker_lab.suites.linux.linux_metadata.closed_ciphertext_digest', return_value='a'*64):
            self.exercise('passphrase', case, fixture)
        create, read = case.private_terminal_operation.call_args_list
        self.assertEqual(create.args[1], [self.binary, 'create', '--mode', 'privileged', '--method', 'veracrypt', '--cipher', 'twofish', self.image, '--size=512MiB'])
        self.assertEqual(create.args[5], ['linux-veracrypt-password', 'linux-veracrypt-confirm', 'linux-initialize'])
        self.assertEqual(create.kwargs['storage_context']['image'], self.image)
        self.assertEqual(create.args[6], read.args[6] * 3)
        self.assertNotIn(read.args[6][0].decode(), str(case.add_evidence.call_args_list))
