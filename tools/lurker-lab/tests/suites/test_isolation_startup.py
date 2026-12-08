from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.isolation_startup import retire_startup_root, startup_process


class IsolationStartupControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.journal = Path(directory.name).resolve()
        (self.journal / 'root').mkdir()
        (self.journal / 'runs/startup').mkdir(parents=True)
        self.claim = {'transaction': 'a'*32, 'lock': {'token': 'b'*32}}
        self.supervisor = {'pid': 100, 'signature': 'original birth', 'signature_tz': 'UTC'}
        self.records = {'intent.json': self.claim | {'supervisor': self.supervisor},
                        'pid.json': {'pid': 101}, 'child-terminal.json': {'pid': 101, 'exit': 0, 'supervisor': self.supervisor}}

    def retirement(self, *, live=False, busy=False):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.isolation_startup.'
        stack.enter_context(patch(module + 'root_record', side_effect=lambda path: self.records[path.name]))
        stack.enter_context(patch(module + 'root_path', side_effect=lambda path, *args: Path(path)))
        stack.enter_context(patch(module + 'inspect_prepared', return_value={'tree': [{'path': '/'}]}))
        result = {'exit': 0, 'stdout': 'original birth\n', 'stderr': ''} if live else {'exit': 1, 'stdout': '', 'stderr': ''}
        stack.enter_context(patch(module + 'startup_query', return_value=lambda _: result))
        refs = stack.enter_context(patch(module + 'root_references', return_value={
            'schema': 1, 'root': {'device': 1, 'inode': 2}, 'processes': [201] if busy else []}))
        save = stack.enter_context(patch(module + 'save_record'))
        return refs, save

    def test_live_original_supervisor_cannot_authorize_removal(self):
        references, save = self.retirement(live=True)
        with self.assertRaisesRegex(ValueError, 'supervisor is live or uncertain'):
            retire_startup_root(self.journal, self.claim)
        references.assert_not_called()
        save.assert_not_called()
        self.assertTrue((self.journal / 'root').is_dir())

    def test_another_root_or_file_user_blocks_removal_after_direct_child_exit(self):
        _, save = self.retirement(busy=True)
        with self.assertRaisesRegex(ValueError, 'native process references'):
            retire_startup_root(self.journal, self.claim)
        save.assert_not_called()
        self.assertTrue((self.journal / 'root').is_dir())

    def test_forged_terminal_pid_is_rejected_before_reference_or_removal_operations(self):
        self.records['child-terminal.json']['pid'] = 102
        references, save = self.retirement()
        with self.assertRaisesRegex(ValueError, 'original process or owner'):
            retire_startup_root(self.journal, self.claim)
        references.assert_not_called()
        save.assert_not_called()

    def test_verified_terminal_startup_removes_only_its_root_and_retains_journals(self):
        (self.journal / 'runs/startup/exec.intent.json').touch()
        _, save = self.retirement()
        result = retire_startup_root(self.journal, self.claim)
        self.assertEqual((result['state'], result['root_absent'], result['execution_started']), ('retired-startup', True, True))
        self.assertFalse((self.journal / 'root').exists())
        self.assertTrue((self.journal / 'runs/startup').is_dir())
        self.assertEqual([call.args[0].name for call in save.call_args_list], ['retire.intent.json', 'retired.json'])

    def test_empty_failed_or_oversized_native_birth_is_not_a_process_identity(self):
        for result in ({'exit': 1, 'stdout': '', 'stderr': ''}, {'exit': 0, 'stdout': '', 'stderr': ''},
                       {'exit': 0, 'stdout': 'x'*129, 'stderr': ''}, {'exit': 0, 'stdout': 'birth', 'stderr': 'warning'}):
            with self.assertRaisesRegex(ValueError, 'birth identity'):
                startup_process(lambda _: result, 100)
