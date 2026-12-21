"""Check DragonFly R07 with a synthetic closed image and a private terminal stub."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.suites.directories.directory_credential_recipe import credential_entry_secret
from lurker_lab.suites.dragonfly import dragonfly_credential as credential
from lurker_lab.suites.interfaces.terminal_credentials import encode_terminal_credentials
from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.schema import plan_row
from lurker_lab.suites.storage.storage_commands import storage_cli_command


class DragonFlyCredentialTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        recipe = credential.dragonfly_credential_recipe()
        row = {key: recipe[key] for key in ('key', 'id', 'host', 'suite', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[check['id'] for check in recipe['assertions']])
        self.case = Case({}, plan_row(row), recipe, '1' * 64, root / 'results', root / 'work')
        for check in recipe['assertions']:
            if check['id'] == 'credential-source-admitted':
                break
            self.case.check(check['id'], check['expected'])
        self.assertEqual(self.case.steps[-1]['id'], 'close-write-native-resources-released')
        self.image = root / 'image'
        self.image.write_bytes(b'closed')
        self.point = str(root / 'mount')
        self.secret = credential_entry_secret()
        claim = {'source_parent': str(root), 'source_parent_identity': mount_root_metadata(root.stat()),
                 'source': storage_source_record(self.image.stat()), 'image': str(self.image), 'mountpoint': self.point}
        state = {'status': 'closed', 'next_phase': 1,
                 'release': {'kernel_vnodes': 0, 'kernel_mappers': 0, 'process_references': 0}}
        self.fixture = SimpleNamespace(case=self.case, identity=SimpleNamespace(system='DragonFly'), claim=claim,
                                       state=state, inputs=None, environment={}, uncertain=False,
                                       call=Mock(return_value={'state': state}))
        self.frontend = SimpleNamespace(case=self.case, binding=(str(self.image), self.point), next_action=3,
                                        last_dispatched='close-write', state={},
                                        command_argv=lambda *args: storage_cli_command('dragonflybsd', '/cli', *args))
        self.enterContext(patch.object(credential, 'installed_package_unchanged',
                                       return_value={'bytes_match': True, 'admin_owned': True}))
        self.result = {'status': 'completed', 'protocol_valid': True, 'exit': 1, 'duration_ms': 1,
                       'published_log': None, 'argv': ['/cli'], 'diagnostics': {'refusal': True}}
        self.case.private_terminal_operation = Mock(return_value=self.result)

    def check_refusals(self):
        credential.observe_credential_refusals(self.case, self.frontend, self.fixture, self.secret)

    def test_private_inputs_and_original_vault_are_preserved(self):
        self.assertEqual(self.case.recipe['key'], 'dragonflybsd/R07/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default')
        self.check_refusals()
        calls = self.case.private_terminal_operation.call_args_list
        self.assertEqual([call.args[6] for call in calls], [[self.secret.strip()], [b''], [None]])
        for call in calls:
            self.assertEqual(call.args[5], ['Passphrase: '])
            encode_terminal_credentials(call.args[6], call.kwargs['credential_mode'], True)
        self.assertEqual(calls[0].args[1], ['/cli', 'mount', '--method', 'luks1', str(self.image), self.point])
        self.assertEqual(calls[2].args[1], ['/cli', 'create', str(self.image.with_name('cancelled')), '--size=512MiB'])
        self.assertEqual(self.case.recipe['assertions'][len(self.case.steps)]['id'], 'open-append-installed-source-match')
        self.assertEqual(self.fixture.call.call_count, 3)
        self.assertNotIn(self.secret.strip(), json_bytes(self.case.steps))
        self.assertFalse(self.fixture.uncertain)

    def test_wrong_phase_and_replaced_binding_prevent_input(self):
        self.frontend.next_action = 2
        with self.assertRaises(ValueError):
            self.check_refusals()
        self.frontend.next_action = 3
        self.frontend.binding = ('/other', self.point)
        with self.assertRaises(ValueError):
            self.check_refusals()
        self.case.private_terminal_operation.assert_not_called()

    def test_a_generic_error_cannot_prove_a_password_refusal(self):
        self.result['diagnostics']['refusal'] = False
        with self.assertRaisesRegex(CaseFailed, 'trimmed-password-diagnostic'):
            self.check_refusals()
        self.assertEqual(self.case.private_terminal_operation.call_count, 1)

    def test_a_terminal_read_error_cannot_prove_cancellation(self):
        expected = self.case.recipe['parameters']['private_diagnostics']['cancelled-create']
        self.assertFalse(terminal_diagnostics(b'Read passphrase: I/O error', expected)['refusal'])
        self.assertTrue(terminal_diagnostics(b'Read passphrase: Passphrase entry cancelled', expected)['refusal'])

    def test_changed_image_stops_further_input_and_prevents_retirement(self):
        def changed(*args, **kwargs):
            self.image.write_bytes(b'ALTER!')
            return self.result

        self.case.private_terminal_operation.side_effect = changed
        with self.assertRaisesRegex(CaseFailed, 'trimmed-password-ciphertext-stable'):
            self.check_refusals()
        self.assertTrue(self.fixture.uncertain)
        self.assertEqual(self.case.private_terminal_operation.call_count, 1)

    def test_a_kernel_reference_keeps_the_fixture(self):
        self.fixture.state['release']['kernel_vnodes'] = 1
        with self.assertRaisesRegex(CaseFailed, 'trimmed-password-publication-absent'):
            self.check_refusals()
        self.assertTrue(self.fixture.uncertain)
