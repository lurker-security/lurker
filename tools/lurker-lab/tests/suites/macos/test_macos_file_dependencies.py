"""Mac E11 fault controls use inert native tools and a simulated discovery probe."""

from dataclasses import replace
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.file_crypto.file_dependencies import file_dependencies
from lurker_lab.suites.file_crypto.file_dependencies_recipe import file_dependencies_recipe
from lurker_lab.suites.file_crypto.isolation_commands import DEPENDENCY_DIAGNOSTICS
from file_crypto.test_file_output import PASSWORD
from file_crypto.test_file_truncated import TruncatedControl


class MacDependencyControl(TruncatedControl):
    def __init__(self, testcase):
        super().__init__(testcase)
        self.change('\nnative()\n', '''
if backend!='age':
 # PARTIAL_OUTPUT
 print(REASONS[backend],file=sys.stderr)
 raise SystemExit(2)
'''.replace('REASONS', repr(DEPENDENCY_DIAGNOSTICS)))

    def execute(self, missing='gnupg', probe=True, post_match=True, same_lock=True):
        def configure(recipe):
            recipe.clear()
            recipe.update(file_dependencies_recipe('macos', missing))
            recipe['parameters']['input'] = self.expected

        # The launcher has its own profile and alias controls. Here, use the
        # actual command order, environment and private terminal on this host.
        def launcher(python, scope):
            program = """
import json, os, sys
assert os.environ['PATH']==json.loads(sys.argv[1])['search_path']
if len(sys.argv)==2:
    print(sys.argv[1] if PROBE else '{}')
else:
    os.execv(sys.argv[2],sys.argv[2:])
"""
            return [python, '-I', '-S', '-B', '-c', program.replace('PROBE', repr(probe)), json.dumps(scope)]

        name, version = ('openssl', 'OpenSSL 3.5.4') if missing == 'gnupg' else ('gpg', 'gpg (GnuPG) 2.5')
        tool = self.fixture.executable(name, 'print(' + repr(version) + ')')
        inputs = replace(self.inputs, tools={'python': self.inputs.tools['python'], name: str(tool)})
        identity = SimpleNamespace(system='Darwin', uid=os.getuid(), host_id='macos')
        lock = {'uid': identity.uid, 'host_id': identity.host_id}
        record = {'sha256': sha256_file(self.binary), 'mode': 0o755, 'bytes': self.binary.stat().st_size}
        state = {'installed': {'layout': 'macos', 'files': {'Contents/MacOS/lurker': record}},
                 'verified_installation_lock': lock if same_lock else {}}
        self.case = self.fixture.case('E01', configure, host='macos')
        post = {'bytes_match': post_match, 'admin_owned': True}
        with (patch('lurker_lab.suites.file_crypto.file_dependencies.administrator_python', side_effect=AssertionError),
              patch('lurker_lab.suites.file_crypto.file_dependencies.installed_candidate', side_effect=self.installed),
              patch('lurker_lab.suites.macos.macos_file_dependencies.macos_candidate', return_value=post),
              patch('lurker_lab.suites.macos.macos_file_dependencies.sandbox_prefix', side_effect=launcher),
              patch('lurker_lab.suites.macos.macos_file_dependencies.secrets.token_urlsafe', return_value=PASSWORD) as generated):
            result = self.case.run(lambda case: file_dependencies(case, inputs, identity, state, self.payload, lock))
        self.credential_calls = generated.call_count
        self.testcase.assertEqual(result['cleanup'], 'clean')
        for tree in ('payload', 'home', 'tmp'):
            self.testcase.assertFalse((self.case.work / tree).exists())
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    for secret in (PASSWORD.encode(), PASSWORD.encode().hex().encode()):
                        self.testcase.assertNotIn(secret, path.read_bytes(), str(path))
        return result


class MacDependencyControls(unittest.TestCase):
    def test_both_missing_tools_require_a_specific_refusal_and_private_age_recovery(self):
        for missing in DEPENDENCY_DIAGNOSTICS:
            with self.subTest(missing=missing):
                result = MacDependencyControl(self).execute(missing)
                self.assertEqual((result['status'], len(result['steps'])), ('PASS', 27), result['steps'][-1]['id'])

    def test_unverified_isolation_blocks_before_credentials_or_a_cli_copy(self):
        control = MacDependencyControl(self)
        result = control.execute(probe=False)
        self.assertEqual((result['status'], result['reason'], control.credential_calls), ('BLOCKED', 'setup', 0))
        self.assertEqual(result['steps'][-1]['id'], 'pinned-input-match')

    def test_no_false_success_unrelated_diagnostic_partial_publication_or_input_damage(self):
        faults = [
            ('raise SystemExit(2)', 'raise SystemExit(0)', 'missing-backend-exit'),
            ('print(' + repr(DEPENDENCY_DIAGNOSTICS) + '[backend]', 'print("failure"', 'missing-backend-diagnostic'),
            ('# PARTIAL_OUTPUT', "destination.write_bytes(b'partial')", 'missing-output-absent'),
            ('# PARTIAL_OUTPUT', "source.write_bytes(b'changed')", 'missing-output-absent'),
            ('# PARTIAL_OUTPUT', "(destination.parent/'.lurker-file-extra').touch()", 'missing-output-absent'),
            ('# PARTIAL_OUTPUT', "pathlib.Path(sys.argv[0]).chmod(0o600)", 'age-encrypt-terminal-protocol'),
            ('# WRONG_MODE', 'destination.chmod(0o644)', 'cipher-private'),
            ('# WRONG_RESTORED', "if action=='decrypt':data=b'changed'", 'restored-byte-match'),
        ]
        for marker, replacement, assertion in faults:
            with self.subTest(fault=replacement):
                control = MacDependencyControl(self)
                control.change(marker, replacement)
                result = control.execute('openssl')
                self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', assertion))

    def test_other_lock_cannot_supply_the_installation(self):
        with self.assertRaisesRegex(ValueError, 'login-user sandbox'):
            MacDependencyControl(self).execute(same_lock=False)

    def test_modified_original_application_cannot_pass(self):
        result = MacDependencyControl(self).execute(post_match=False)
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'installed-source-unchanged'))
