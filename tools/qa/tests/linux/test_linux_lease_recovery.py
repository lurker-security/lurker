"""Check the original Linux terminal records after a failed create."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.linux.linux_lease_recovery import confirm_terminal_exit, stopped_create


class FailedCreateTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.work / 'create'
        self.folder.mkdir(mode=0o700)
        pending = dict(boot='boot', authority='proc-start-ticks', pid=103, original_start_ticks=33,
                       role='format', original_absence='unconfirmed')
        self.claim = dict(lock=dict(boot='boot'), image='/original', transaction='tx', source=None)
        self.result = dict(log=str(self.folder / 'observed.log'), status='protocol-error', prompts=2, exit=1,
                           argv=['/usr/lib/lurker/bin/lurker', 'create', '/original', '--size=512MiB'],
                           protocol_valid=False, protocol_error='incomplete-prompt-sequence', terminal_eof=True,
                           retained=True, loop_proof_processes=[pending], process=dict(pid=102, signature='linux:boot:22'),
                           guardian=dict(pid=101, signature='linux:boot:11'),
                           lease_retirement=dict(required=True, complete=False, observation=None))
        self.resources = [dict(item, kind=kind, reason='protocol', operation=str(self.folder)) for kind, item in (
            ('terminal-guardian', self.result['guardian']), ('process', self.result['process']), ('native-loop-proof', pending))]
        self.resources.append(dict(kind='installed-storage-fixture', reason='protocol', operation=str(self.work), transaction='tx'))
        intent = dict(managed=True, cwd=str(self.work), argv=self.result['argv'], storage_context=self.claim | dict(action='create'))
        native = dict(self.result, log=str(self.folder / 'terminal.log'))
        del native['argv']
        for name, value in dict(intent=intent, result=native, observation=self.result, child=self.result['process'],
                                guardian=self.result['guardian']).items():
            atomic_json(self.folder / (name + '.json'), value)

    def test_only_the_recorded_failed_create_is_eligible(self):
        for change in (dict(exit=0), dict(terminal_eof=False), dict(prompts=3), dict(protocol_error='deadline'),
                       dict(argv=['different']), dict(loop_proof_processes=[])):
            with self.subTest(**change), self.assertRaises(ValueError):
                stopped_create(self.result | change, self.claim, self.resources, self.work)
        with self.assertRaises(ValueError):
            stopped_create(self.result, self.claim, self.resources[:-1], self.work)

    def test_all_three_process_births_and_the_original_records_are_required(self):
        terminal = stopped_create(self.result, self.claim, self.resources, self.work)
        with patch('lurker_lab.suites.linux.linux_process_identity.linux_original_process_absence') as check:
            check.return_value = dict(original_absent=True)
            self.assertEqual(confirm_terminal_exit(self.work, terminal), self.folder)
            self.assertEqual([(arg.args[0]['pid'], arg.args[0]['start_ticks']) for arg in check.call_args_list],
                             [(103, 33), (102, 22), (101, 11)])
            check.return_value = dict(original_absent=False)
            with self.assertRaisesRegex(ValueError, 'still present'):
                confirm_terminal_exit(self.work, terminal)
            atomic_json(self.folder / 'child.json', dict(pid=900))
            check.reset_mock()
            with self.assertRaisesRegex(ValueError, 'records changed'):
                confirm_terminal_exit(self.work, terminal)
            check.assert_not_called()
