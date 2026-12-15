from contextlib import ExitStack
import copy
import json
import os
from pathlib import Path
import pwd
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_execution import run_isolated_file_command


SECRET = b'Native-private-isolation-control-961374'


class FileExecutionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        self.case = self.journal/'runs/file-case'
        self.case.mkdir(parents=True)
        self.uid, self.gid = os.getuid(), os.getgid()
        self.claim = {'transaction': 'a'*32, 'lock': {'uid': self.uid}}
        self.supervisor = {'pid': os.getpid(), 'signature': 'original birth', 'signature_tz': 'UTC'}
        self.owner = self.claim | {'kind': 'file-case', 'supervisor': copy.deepcopy(self.supervisor)}
        self.command = {'name': 'age-encrypt', 'argv': ['/usr/lib/lurker/bin/lurker', 'encrypt'],
                        'environment': {'HOME': '/work/home'}, 'prompts': [b'Passphrase: ', b'Confirm passphrase: '],
                        'diagnostics': {}, 'seconds': 60}
        self.prepared = {'root': '/protected/root', 'tree': [{'device': 1, 'inode': 2}]}
        self.saved = []

    def controls(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_execution.'
        stack.enter_context(patch(module+'os.getuid', return_value=0))
        stack.enter_context(patch(module+'os.geteuid', return_value=0))
        stack.enter_context(patch(module+'isolation_command', return_value=self.command))
        stack.enter_context(patch(module+'guard_owner'))
        stack.enter_context(patch(module+'inspect_execution_root', return_value=(self.prepared, [])))
        self.references = stack.enter_context(patch(module+'root_references', return_value={'processes': []}))
        stack.enter_context(patch(module+'root_path', side_effect=lambda path, *args: path))
        stack.enter_context(patch(module+'root_directory', side_effect=lambda path, mode: (path.mkdir(mode=mode), path)[1]))
        stack.enter_context(patch(module+'root_record', side_effect=lambda _: copy.deepcopy(self.owner)))
        stack.enter_context(patch(module+'startup_query', return_value=lambda _: None))
        stack.enter_context(patch(module+'startup_process', return_value=self.supervisor))
        stack.enter_context(patch(module+'pwd.getpwuid', return_value=pwd.struct_passwd(('fixture','x',self.uid,self.gid,'','/home/fixture','/bin/sh'))))
        stack.enter_context(patch(module+'save_record', side_effect=lambda path, value: self.saved.append((path.name, json.loads(json.dumps(value))))))
        fork = stack.enter_context(patch(module+'os.fork', return_value=123))
        admission = stack.enter_context(patch(module+'admit_confined_child', return_value=({'uid': self.uid}, {'pid': 123, 'signature': 'child birth'})))
        observer = stack.enter_context(patch(module+'observe_private_terminal', side_effect=self.observe))
        return fork, admission, observer

    def observe(self, master, child, prompts, credentials, diagnostics, seconds, emit):
        self.assertEqual(credentials, [SECRET, SECRET])
        observation = {'schema': 1, 'pid': child, 'exit': 0, 'protocol_valid': True, 'protocol_error': None,
                       'output_policy': 'withhold', 'retained': False, 'prompts': 2, 'captured_native_bytes': 12, 'diagnostics': {}}
        terminal = {'schema': 1, 'pid': child, 'exit': 0, 'retained': False}
        emit('observation', observation)
        emit('terminal', terminal)
        return {'observation': observation, 'terminal': terminal}

    def run_command(self, credential=SECRET):
        return run_isolated_file_command(self.journal, self.claim, 'age-encrypt', credential)

    def test_private_input_is_given_only_to_the_observer_and_never_to_a_journal(self):
        fork, admission, observer = self.controls()
        result = self.run_command()
        self.assertEqual((result['state'], result['observation']['exit']), ('file-command-terminal', 0))
        fork.assert_called_once()
        admission.assert_called_once()
        observer.assert_called_once()
        self.assertNotIn(SECRET.decode(), json.dumps(self.saved))
        self.assertNotIn('terminal.bin', [name for name, _ in self.saved])
        self.assertEqual(self.saved[-1], ('child-terminal.json', {'schema': 1, 'pid': 123, 'exit': 0,
                         'supervisor': self.supervisor, 'reaped': True}))

    def test_changed_original_supervisor_or_existing_command_cannot_launch(self):
        fork, _, _ = self.controls()
        self.owner['supervisor']['signature'] = 'different birth'
        with self.assertRaisesRegex(ValueError, 'original case supervisor'):
            self.run_command()
        self.owner['supervisor'] = self.supervisor
        (self.case/'age-encrypt').mkdir()
        with self.assertRaisesRegex(ValueError, 'already has an original operation'):
            self.run_command()
        fork.assert_not_called()
        self.assertEqual(self.saved, [])

    def test_bad_private_input_refuses_before_any_case_mutation_or_fork(self):
        fork, _, _ = self.controls()
        with self.assertRaisesRegex(ValueError, 'invalid private input'):
            self.run_command(b'short')
        fork.assert_not_called()
        self.assertEqual(list(self.case.iterdir()), [])
        self.assertEqual(self.saved, [])

    def test_observer_error_preserves_the_reaped_child_receipt_without_a_success_result(self):
        _, _, observer = self.controls()
        def fail(master, child, prompts, credentials, diagnostics, seconds, emit):
            emit('terminal', {'schema': 1, 'pid': child, 'exit': 7, 'retained': False})
            raise ValueError('private observer control')
        observer.side_effect = fail
        with self.assertRaisesRegex(ValueError, 'private observer control'):
            self.run_command()
        self.assertNotIn('result.json', [name for name, _ in self.saved])
        self.assertEqual(self.saved[-1][1]['exit'], 7)
        self.assertTrue(self.saved[-1][1]['reaped'])
        self.assertNotIn(SECRET.decode(), json.dumps(self.saved))

    def test_a_previous_native_user_blocks_the_next_command_before_fork(self):
        fork, _, _ = self.controls()
        self.references.return_value = {'processes': [456]}
        with self.assertRaisesRegex(ValueError, 'previous native root or file user'):
            self.run_command()
        fork.assert_not_called()
        self.assertEqual(self.saved, [])
