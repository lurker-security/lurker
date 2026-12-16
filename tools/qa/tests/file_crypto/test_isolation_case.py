from contextlib import ExitStack
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_case import FILE_CASE_COMMANDS, run_file_case


class FileCaseControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        self.claim = {'transaction': 'a'*32, 'lock': {'uid': os.getuid()}, 'specification': {'schema': 3}}
        self.supervisor = {'pid': 123, 'signature': 'original birth'}
        self.records, self.credentials = {}, []
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_case.'
        self.inspection = stack.enter_context(patch(module+'inspect_prepared', return_value={'specification_sha256': 'b'*64}))
        stack.enter_context(patch(module+'root_directory', side_effect=lambda path, mode: (path.mkdir(mode=mode), path)[1]))
        stack.enter_context(patch(module+'root_path', side_effect=lambda path, *args: path))
        stack.enter_context(patch(module+'startup_query', return_value=lambda _: None))
        stack.enter_context(patch(module+'startup_process', return_value=self.supervisor))
        stack.enter_context(patch(module+'file_case_facts', return_value={'restored-byte-match': True}))
        stack.enter_context(patch(module+'save_record', side_effect=lambda path, value: self.records.__setitem__(path.name, json.loads(json.dumps(value)))))
        stack.enter_context(patch(module+'root_record', side_effect=lambda path: copy.deepcopy(self.records[path.name])))
        self.command = stack.enter_context(patch(module+'run_isolated_file_command', side_effect=self.execute))

    def execute(self, journal, claim, name, credential):
        self.credentials.append(credential)
        self.assertEqual((journal, claim), (self.journal, self.claim))
        return {'command': name, 'observation': {'exit': 0, 'protocol_valid': True}}

    def test_fresh_supervisor_generates_one_private_credential_for_the_fixed_sequence(self):
        result = run_file_case(self.journal, self.claim)
        self.assertEqual(list(result['commands']), list(FILE_CASE_COMMANDS))
        self.assertEqual(len(self.credentials), 4)
        self.assertEqual(len(set(self.credentials)), 1)
        self.assertEqual(len(self.credentials[0]), 64)
        self.assertNotIn(self.credentials[0].decode(), json.dumps(self.records))
        self.assertEqual(result['facts'], {'restored-byte-match': True})
        self.assertEqual(self.records['returning.json']['commands_returned'], list(FILE_CASE_COMMANDS))

    def test_repeat_returns_original_without_regenerating_or_rerunning_commands(self):
        result = run_file_case(self.journal, self.claim)
        with patch('lurker_lab.suites.file_crypto.isolation_case.os.urandom', side_effect=AssertionError('secret must not be regenerated')):
            self.assertEqual(run_file_case(self.journal, self.claim), result)
        self.assertEqual(self.command.call_count, 4)

    def test_interrupted_original_sequence_has_no_success_result_and_cannot_restart(self):
        def fail(journal, claim, name, credential):
            if name == 'missing-backend':
                raise ValueError('observer control')
            return self.execute(journal, claim, name, credential)
        self.command.side_effect = fail
        with self.assertRaisesRegex(ValueError, 'observer control'):
            run_file_case(self.journal, self.claim)
        self.assertNotIn('result.json', self.records)
        self.assertEqual(self.records['returning.json']['commands_returned'], ['backend-version'])
        count = self.command.call_count
        with self.assertRaises(KeyError):
            run_file_case(self.journal, self.claim)
        self.assertEqual(self.command.call_count, count)

    def test_previous_startup_or_retirement_cannot_start_a_file_case(self):
        (self.journal/'runs').mkdir()
        with self.assertRaisesRegex(ValueError, 'fresh public-input'):
            run_file_case(self.journal, self.claim)
        self.command.assert_not_called()
        self.assertEqual(self.records, {})
