"""Opt-in upstream PQ fixture controls; these never execute Lurker."""

from datetime import timedelta
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from lurker_lab.common.scratch import scratch_root
from types import SimpleNamespace
import unittest

from lurker_lab.common.records import atomic_bytes, json_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.suites.cases import Case
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.file_crypto.gpg_recipients_fixture import GnuPGRecipients
from lurker_lab.suites.file_crypto.gpg_recipient_metadata import recipient_profile
from test_schema import plan
from file_crypto import test_gpg_recipients as controls


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class NativeGnuPGRecipientFixtures(unittest.TestCase):
    def test_two_pq_recipients_restore_independently_and_an_empty_keyring_cannot_restore(self):
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        root = Path(tempfile.mkdtemp(prefix='ll-gr-test-', dir=scratch_root())).resolve()
        recipients, clean = None, False
        case = None
        try:
            archive = root / 'tools.zip'
            packaged = package_tools(archive)
            inputs = SimpleNamespace(tools=tools | {'python': sys.executable}, tools_archive=archive,
                                     tools_sha256=packaged['sha256'], environment={'PATH': '/usr/bin:/bin'})
            recipe = {'key': key_for('debian', 'E04'), 'host': 'debian', 'id': 'E04', 'suite': 'file',
                      'requires': [], 'timeout_seconds': 60, 'parameters': {}, 'artifact_kind': 'none',
                      'cleanup': 'private-files-removed',
                      'assertions': [assertion('recipient-fixtures-ready'), assertion('cleanup-complete')]}
            row = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
            row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       assertions=[item['id'] for item in recipe['assertions']])
            frozen = plan()
            frozen.update(created=utc_text(utc_now()), deadline=utc_text(utc_now() + timedelta(seconds=150)), plan=[row])
            case = Case(frozen, row, recipe, '1' * 64, root / 'results', root / 'work')
            recipients = GnuPGRecipients(case, inputs, key_type='pq')
            observation = recipients.prepare()
            case.add_evidence('upstream-recipient-fixtures', observation)
            case.check('recipient-fixtures-ready', all(observation[name] for name in ('private_keys', 'distinct', 'agents_live', 'root_private')))
            payload = recipients.root / 'input.pdf'
            expected = b'Public native PQ fixture control.\n' * 20
            atomic_bytes(payload, expected)
            cipher = recipients.root / 'shared.gpg'
            recipients.command('upstream-encrypt', [*recipients.native('alice'), '--trust-model', 'always',
                               '--require-pqc-encryption', '--recipient-file', recipients.public['alice'],
                               '--recipient-file', recipients.public['bob'], '--output', cipher, '--encrypt', payload],
                               recipients.realms['alice'].environment)
            profile = recipient_profile(cipher)
            self.assertTrue(profile.get('valid') and profile.get('all_post_quantum'), profile)
            self.assertEqual(len(profile['recipients']), 2)
            self.assertIn(profile['encrypted_data_cipher'], (None, 9))
            for name in ('alice', 'bob'):
                destination = recipients.root / (name + '-restored.pdf')
                recipients.command(name + '-upstream-decrypt', [*recipients.native(name), '--pinentry-mode', 'cancel',
                                   '--output', destination, '--decrypt', cipher], recipients.realms[name].environment)
                self.assertEqual(destination.read_bytes(), expected)
            destination = recipients.root / 'empty-keyring-output.pdf'
            result = case.private_operation('empty-keyring-decrypt', [*recipients.native('empty'), '--pinentry-mode', 'cancel',
                                            '--output', str(destination), '--decrypt', str(cipher)],
                                            case.work, recipients.realms['empty'].environment, inputs)
            self.assertTrue(result['protocol_valid'])
            self.assertEqual(result['status'], 'completed')
            self.assertNotEqual(result['exit'], 0)
            self.assertFalse(destination.exists())
            result = recipients.close()
            clean = result['clean']
            case.add_evidence('upstream-recipient-cleanup', result)
            case.check('cleanup-complete', clean)
            self.assertEqual(case.finish()['status'], 'PASS')
            self.assertFalse(recipients.root.exists())
        finally:
            if recipients is not None and not clean:
                clean = recipients.close()['clean']
            if clean and case is not None and not case.retained:
                shutil.rmtree(root)


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class NativeGnuPGRecipientCLIControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.GnuPGRecipientCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | tools)

    def verify(self, host):
        result = self.control.execute(host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'),
                         result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion')

    def test_e04_with_native_ecdh_and_an_inert_cli_boundary(self):
        self.verify('debian')

    def test_e04_mac_recipe_with_native_crypto(self):
        self.verify('macos')
