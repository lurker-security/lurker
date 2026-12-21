from dataclasses import replace
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.source import package_tools
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.file_crypto.gpg_agent_paths import directory_identity
from lurker_lab.suites.file_crypto.gpg_recipients_fixture import GnuPGRecipients
import test_workspace as fixtures
from file_crypto.test_gpg_agent_scope import AGENT
from file_crypto.test_gpg_keyring import LISTING


GPG = r'''import os,pathlib,sys
args=sys.argv[1:];home=pathlib.Path(args[args.index('--homedir')+1]);name=home.parent.name
if '--quick-generate-key' in args:
 directory=home/'private-keys-v1.d';directory.mkdir(mode=0o700)
 assert args[-3:]==['ed25519','cert,sign','0']
 (directory/'primary.key').write_bytes(b'PRIVATE-INERT-KEY-MATERIAL-291743')
elif '--quick-add-key' in args:
 assert args[-4:]==[('A' if name=='alice' else 'C')*40,'cv25519','encr','0']
 (home/'private-keys-v1.d/encryption.key').write_bytes(b'PRIVATE-INERT-KEY-MATERIAL-291743')
elif '--list-keys' in args:
 data=LISTING if name=='alice' else LISTING.replace(b'A'*40,b'C'*40).replace(b'B'*64,b'D'*64)
 if not (home/'private-keys-v1.d/encryption.key').exists():data=data.split(b'sub:')[0]
 sys.stdout.buffer.write(data)
elif '--export' in args:
 path=pathlib.Path(args[args.index('--output')+1]);path.write_bytes(b'PUBLIC-RECIPIENT-'+name.encode());path.chmod(0o600)
else:raise SystemExit(7)
'''


class GnuPGRecipientFixtureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.finish)
        self.gpg = self.fixture.executable('gpg', GPG.replace('LISTING', repr(LISTING)))
        self.fixture.executable('gpg-agent', AGENT.replace('settimeout(3)', 'settimeout(10)'))
        self.fixture.executable('gpgconf', "import pathlib,sys\na=sys.argv[1:];print(pathlib.Path(a[a.index('--homedir')+1])/'S.gpg-agent')")
        archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'gpg': str(self.gpg)},
                              tools_archive=archive, tools_sha256=packaged['sha256'])
        def configure(recipe):
            recipe['parameters'] = {}
            recipe['assertions'] = [assertion('recipient-fixtures-ready')]
        self.case = self.fixture.case('E01', configure)
        self.recipients = GnuPGRecipients(self.case, self.inputs)

    def finish(self):
        terminal = True
        for scope in self.recipients.scopes.values():
            result = scope.close()
            terminal = terminal and result.get('clean') is True
        if terminal:
            if self.recipients.root.exists() and directory_identity(self.recipients.root) == self.recipients.root_id:
                shutil.rmtree(self.recipients.root)
            self.fixture.doCleanups()
        else:
            # Keep original scope journals and fixture bytes if their processes
            # remain unresolved. TemporaryDirectory must not erase them at GC.
            self.fixture.temporary._finalizer.detach()

    def test_distinct_private_keyrings_agents_and_wrappers_are_removed_after_verified_close(self):
        result = self.recipients.prepare()
        self.assertTrue(all(result[name] for name in ('private_keys', 'distinct', 'agents_live', 'root_private')))
        self.assertLess(len(str(self.recipients.realms['alice'].home / 'S.gpg-agent')), 100)
        self.assertEqual(set(self.recipients.realms), {'alice', 'bob', 'empty'})
        self.assertEqual(list(self.recipients.realms['empty'].home.iterdir()), [])
        self.assertTrue(self.recipients.close()['clean'])
        self.assertFalse(self.recipients.root.exists())
        self.assertTrue(self.recipients.close()['clean'])
        for path in self.case.result_root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'PRIVATE-INERT-KEY-MATERIAL-291743', path.read_bytes())

    def test_a_different_subkey_blocks_fixture_preparation_and_closes_only_its_own_agent(self):
        self.gpg.write_text(self.gpg.read_text().replace(':255:18:', ':768:8:'))
        with self.assertRaises(CaseBlocked):
            self.recipients.prepare()
        self.assertEqual(self.case.status, 'BLOCKED')
        self.assertEqual(set(self.recipients.scopes), {'alice'})
        self.assertTrue(self.recipients.close()['clean'])
        self.assertFalse(self.recipients.root.exists())

    def test_recipient_agent_policy_is_frozen_in_both_original_launch_intents(self):
        self.recipients.accepted_agent_exits = (0, 2)
        self.recipients.prepare()
        for scope in self.recipients.scopes.values():
            self.assertEqual(scope.intent['accepted_agent_exits'], [0, 2])
        self.assertTrue(self.recipients.close()['clean'])

    def test_retained_product_ownership_prevents_any_agent_close_or_private_tree_removal(self):
        scope = Mock()
        scope.retained.return_value = [{'kind': 'gnupg-agent-scope', 'reason': 'ownership'}]
        self.recipients.scopes['alice'] = scope
        self.case.retained.append({'kind': 'process', 'reason': 'timeout'})
        self.assertFalse(self.recipients.close()['clean'])
        scope.close.assert_not_called()
        self.assertTrue(self.recipients.root.exists())
        self.assertIn('gnupg-agent-scope', {item['kind'] for item in self.case.retained})
        self.assertEqual(self.case.retained[-1], {'kind': 'private-fixture', 'path': str(self.recipients.root), 'reason': 'ownership'})
        del self.recipients.scopes['alice']

    def test_changed_root_identity_is_retained_after_terminal_agent_observations(self):
        original = directory_identity
        def changed(path):
            value = original(path)
            return value | {'inode': 0} if Path(path) == self.recipients.root else value
        with patch('lurker_lab.suites.file_crypto.gpg_recipients_fixture.directory_identity', side_effect=changed):
            result = self.recipients.close()
        self.assertFalse(result['clean'])
        self.assertTrue(self.recipients.root.exists())
        self.assertEqual(self.case.retained[-1]['kind'], 'private-fixture')
