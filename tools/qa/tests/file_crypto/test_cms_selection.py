from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.cms_selection import CMSSelection, select_provider
from lurker_lab.suites.packages.installed import private_environment
import test_workspace as fixtures


class CMSSelectionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.openssl = self.fixture.executable('native-openssl', 'print("OpenSSL 3.5.4 native fixture")')
        self.library = self.fixture.root / 'libcrypto-fixture'
        self.library.write_bytes(b'inert reference library identity')
        self.provider = {'executable': str(self.openssl), 'library': {'path': str(self.library), 'sha256': sha256_file(self.library), 'version': '3.5.4'}}
        archive = self.fixture.root / 'tools.zip'
        tools = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'openssl': str(self.openssl)},
                              tools_archive=archive, tools_sha256=tools['sha256'], native_providers={'file.cms-shared': self.provider})
        self.case = self.fixture.case('E01')
        self.selected = select_provider(self.inputs)
        self.selection = CMSSelection(self.case, self.inputs, private_environment(self.case, self.inputs), self.selected)

    def invoke(self):
        path = shutil.which('openssl', path=self.selection.environment['PATH'])
        return self.case.private_operation('probe', [path, 'version'], self.case.work, self.selection.environment, self.inputs)

    def test_selected_native_command_and_reference_library_are_both_bound_without_argument_logging(self):
        self.assertEqual(self.invoke()['exit'], 0)
        result = self.selection.observation()
        self.assertTrue(result['valid'] and result['all_match'])
        self.assertEqual(result['queries'], {'version': 1, 'modules-directory': 0, 'certificate-decrypt': 0,
                                             'private-key-decrypt': 0, 'other': 0})
        self.assertNotIn('argv', str(result))

    def test_changed_reference_library_refuses_exec_and_invalidates_its_observation(self):
        self.library.write_bytes(b'changed native library')
        self.assertIsNone(select_provider(self.inputs))
        self.assertEqual(self.invoke()['exit'], 126)
        self.assertFalse(self.selection.observation()['all_match'])

    def test_certificate_decryption_is_classified_without_publishing_private_path_arguments(self):
        path = shutil.which('openssl', path=self.selection.environment['PATH'])
        argv = [path, 'cms', '-binary', '-in', '/private/control-input', '-out', '/private/control-output',
                '-decrypt', '-inform', 'DER', '-inkey', '/private/control-key', '-recip', '/private/control-certificate']
        self.assertEqual(self.case.private_operation('certificate', argv, self.case.work, self.selection.environment, self.inputs)['exit'], 0)
        self.assertEqual(self.case.private_operation('key-only', argv[:-2], self.case.work, self.selection.environment, self.inputs)['exit'], 0)
        changed = list(argv)
        changed[9] = 'PEM'
        self.assertEqual(self.case.private_operation('other-format', changed, self.case.work, self.selection.environment, self.inputs)['exit'], 0)
        result = self.selection.observation()
        self.assertEqual(result['queries'], {'version': 0, 'modules-directory': 0, 'certificate-decrypt': 1,
                                             'private-key-decrypt': 1, 'other': 1})
        self.assertNotIn('/private/control-', str(result))

    def test_changed_executable_cannot_keep_the_original_selection_proof(self):
        self.openssl.write_text(self.openssl.read_text() + '\nraise SystemExit(9)\n')
        self.assertEqual(self.invoke()['exit'], 126)
        self.assertFalse(self.selection.observation()['all_match'])

    def test_missing_or_different_native_provider_cannot_be_selected(self):
        self.assertIsNone(select_provider(replace(self.inputs, native_providers=None)))
        self.provider['executable'] = '/unassigned/native/openssl'
        self.assertIsNone(select_provider(self.inputs))

    def test_nonregular_or_malformed_invocation_records_are_never_published_as_proof(self):
        os.mkfifo(self.selection.events / 'fixture', mode=0o600)
        self.assertFalse(self.selection.observation()['valid'])
        (self.selection.events / 'fixture').unlink()
        (self.selection.events / 'fixture').write_text('{"private-data":"must-not-be-published"}')
        result = self.selection.observation()
        self.assertFalse(result['valid'])
        self.assertNotIn('must-not-be-published', str(result))
