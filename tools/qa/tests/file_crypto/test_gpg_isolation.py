from dataclasses import replace
from pathlib import Path
import os
import shutil
import sys
import unittest
from unittest.mock import patch

from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.gpg_isolation import GnuPGIsolation
from lurker_lab.suites.packages.installed import private_environment
import test_workspace as fixtures


class GnuPGIsolationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.gpg = self.fixture.executable('native-gpg-fixture', 'import os,pathlib,sys\nassert sys.argv[1]=="--no-autostart"\n'
            'assert sys.argv[2]=="--homedir"\nassert pathlib.Path(sys.argv[3])==pathlib.Path(os.environ["HOME"])/"keyring"\n')
        archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'gpg': str(self.gpg)},
                              tools_archive=archive, tools_sha256=packaged['sha256'])
        self.case = self.fixture.case('E01')
        environment = private_environment(self.case, self.inputs)
        self.scratch = self.fixture.root / 'scratch'
        self.scratch.mkdir(mode=0o700)
        with patch('lurker_lab.suites.file_crypto.gpg_isolation.temporary_root', return_value=self.scratch):
            self.isolation = GnuPGIsolation(self.case, self.inputs, environment)

    def invoke(self, arguments=()):
        gpg = shutil.which('gpg', path=self.isolation.environment['PATH'])
        return self.case.private_operation('probe', [gpg, *arguments], self.case.work, self.isolation.environment, self.inputs)

    def test_selected_native_tool_receives_no_autostart_and_proves_its_private_home(self):
        result = self.invoke()
        self.assertEqual(result['exit'], 0)
        observed = self.isolation.observation()
        self.assertTrue(observed['valid'] and observed['all_confined'] and observed['all_match'] and observed['autostart_disabled'])
        self.assertEqual(observed['invocations'], 1)
        self.assertNotEqual(self.isolation.environment['HOME'], str(Path.home()))

    def session(self, home):
        return self.invoke(['--passphrase-fd', '0', '--homedir', str(home), '--no-autostart', '--decrypt'])

    def test_fresh_passphrase_session_must_disappear_after_decryption(self):
        home = self.scratch / 'lurker-gpg-ABC123'
        home.mkdir(mode=0o700)
        self.assertEqual(self.session(home)['exit'], 0)
        self.assertFalse(self.isolation.observation()['valid'])
        home.rmdir()
        proof = self.isolation.observation()
        self.assertTrue(proof['all_confined'] and proof['valid'])
        self.assertNotIn(str(home), str(proof))

    def test_never_use_existing_keyrings_for_passphrase_decryption(self):
        home = self.scratch / 'lurker-gpg-ABC123'
        home.mkdir(mode=0o700)
        (home / 'pubring.kbx').touch()
        self.assertEqual(self.session(home)['exit'], 126)

    def test_reject_an_unrelated_directory_in_the_scratch_root(self):
        home = self.scratch / 'keyring'
        home.mkdir(mode=0o700)
        self.assertEqual(self.session(home)['exit'], 126)

    def test_reject_a_session_without_the_passphrase_mode(self):
        home = self.scratch / 'lurker-gpg-ABC123'
        home.mkdir(mode=0o700)
        self.assertEqual(self.invoke(['--homedir', str(home), '--decrypt'])['exit'], 126)

    def test_reject_a_symlink_to_a_session(self):
        home = self.scratch / 'lurker-gpg-ABC123'
        home.symlink_to(self.fixture.root)
        self.assertEqual(self.session(home)['exit'], 126)

    def test_product_temporary_homedir_is_allowed_only_inside_the_owned_fixture(self):
        home = Path(self.isolation.environment['TMPDIR']) / 'product-gpg'
        home.mkdir(mode=0o700)
        home.chmod(0o755)
        self.assertEqual(self.invoke(['--homedir', str(home)])['exit'], 0)
        self.assertTrue(self.isolation.observation()['all_confined'])

    def test_world_readable_fixture_root_is_refused_even_when_the_homedir_is_private(self):
        root = Path(self.isolation.environment['TMPDIR'])
        home = root / 'product-gpg'
        home.mkdir(mode=0o700)
        root.chmod(0o755)
        self.addCleanup(root.chmod, 0o700)
        self.assertEqual(self.invoke(['--homedir', str(home)])['exit'], 126)
        self.assertFalse(self.isolation.observation()['all_confined'])

    def test_group_writable_temporary_homedir_is_refused(self):
        home = Path(self.isolation.environment['TMPDIR']) / 'product-gpg'
        home.mkdir(mode=0o700)
        home.chmod(0o775)
        self.assertEqual(self.invoke(['--homedir', str(home)])['exit'], 126)
        self.assertFalse(self.isolation.observation()['all_confined'])

    def test_operator_home_is_refused_before_the_native_gpg_executes(self):
        self.assertEqual(self.invoke(['--homedir', str(self.fixture.root)])['exit'], 126)
        self.assertFalse(self.isolation.observation()['all_confined'])

    def test_changed_native_executable_cannot_keep_the_original_tool_proof(self):
        self.gpg.write_text(self.gpg.read_text() + '\nraise SystemExit(9)\n')
        self.assertEqual(self.invoke()['exit'], 126)
        self.assertFalse(self.isolation.observation()['all_match'])

    def test_malformed_or_unexecuted_invocations_supply_no_confinement_proof(self):
        self.assertFalse(self.isolation.observation()['all_confined'])
        (self.isolation.events / 'fixture').write_text('{"private-input":"do-not-publish-fixture"}')
        result = self.isolation.observation()
        self.assertFalse(result['valid'])
        self.assertNotIn('do-not-publish-fixture', str(result))

    def test_nonregular_invocation_file_cannot_block_the_observer(self):
        os.mkfifo(self.isolation.events / 'fixture', mode=0o600)
        self.assertFalse(self.isolation.observation()['valid'])

    def test_two_explicit_realms_have_separate_keyrings_wrappers_and_invocation_proofs(self):
        home = Path(self.isolation.environment['HOME']) / 'alice'
        home.mkdir(mode=0o700)
        second = GnuPGIsolation(self.case, self.inputs, self.isolation.environment | {'HOME': str(home)}, label='alice')
        self.assertNotEqual(second.home, self.isolation.home)
        self.assertNotEqual(second.bin, self.isolation.bin)
        gpg = shutil.which('gpg', path=second.environment['PATH'])
        result = self.case.private_operation('alice-probe', [gpg], self.case.work, second.environment, self.inputs)
        self.assertEqual(result['exit'], 0)
        self.assertTrue(second.observation()['all_confined'])
        self.assertEqual(second.observation()['invocations'], 1)
        self.assertEqual(self.isolation.observation()['invocations'], 0)
