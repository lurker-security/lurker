"""Only an on-time private E09 receipt can resolve an earlier missing observation."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.interfaces.terminal_worker import WITHHELD_LOG
from lurker_lab.suites.linux.linux_refusal_recovery import confirm_refusal
from lurker_lab.suites.packages.retained_host import late_exit_program


class LateRefusal(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        op = self.work / 'decrypt-refuse-existing'
        op.mkdir(mode=0o700)
        self.op = op
        for name in ('observed.log', 'terminal.log'):
            (op / name).write_bytes(WITHHELD_LOG)
        times = dict(started='2026-01-01T02:00:06.046Z', deadline='2026-01-01T02:00:21.046Z')
        processes = dict(guardian=dict(pid=11, signature='linux:boot:22'), process=dict(pid=12, signature='linux:boot:23'))
        observed = dict(**times, **processes, ended='2026-01-01T02:00:27.056Z', argv=['python'], status='observer-timeout')
        self.check = dict(boot='boot', tools_sha256='a' * 64, observed=observed, diagnostics={'refusal': 'exists'})
        intent = dict(**times, managed=True, cwd=str(self.work), argv=observed['argv'], diagnostics=self.check['diagnostics'],
                      tools_sha256=self.check['tools_sha256'], output_policy='withhold', prompts=[], credentials='none')
        self.result = dict(**times, **processes, schema=1, status='completed', exit=1, terminal_eof=True,
                           ended='2026-01-01T02:00:13.368Z', log=str(op / 'terminal.log'), output_policy='withhold',
                           prompts=0, retained=False, diagnostics=dict(refusal=True, prompt=False, signal=False),
                           protocol_valid=True, protocol_error=None)
        for name, record in dict(observation=observed, guardian=processes['guardian'], launcher=processes['guardian'],
                                 child=processes['process'], result=self.result, intent=intent).items():
            atomic_json(op / (name + '.json'), record)
        self.absence = self.enterContext(patch(
            'lurker_lab.suites.linux.linux_process_identity.linux_original_process_absence',
            return_value={'original_absent': True}))

    def test_two_birth_checks_and_no_verdict_change(self):
        for release in (False, True):
            compile(late_exit_program(confirm_refusal, release=release), '<recovery>', 'exec')
            self.assertEqual(confirm_refusal(self.work, self.check | dict(release=release)), self.op)
        self.assertEqual([c.args[0]['start_ticks'] for c in self.absence.call_args_list], [22, 23, 22, 23])
        self.assertEqual(self.check['observed']['status'], 'observer-timeout')

    def test_missing_wrong_or_late_completion_keeps_the_grant(self):
        for change in (dict(ended='2026-01-01T02:00:21.047Z'), dict(exit=0), dict(retained=True),
                       dict(terminal_eof=False), dict(prompts=1), dict(diagnostics={}), dict(process={}),
                       dict(guardian={}), dict(log='foreign'), dict(protocol_valid=False)):
            atomic_json(self.op / 'result.json', self.result | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                confirm_refusal(self.work, self.check)
        (self.op / 'result.json').unlink()
        with self.assertRaises(FileNotFoundError):
            confirm_refusal(self.work, self.check)

    def test_still_live_or_changed_process_blocks_release(self):
        self.absence.side_effect = [{'original_absent': True}, {'original_absent': False}]
        with self.assertRaises(ValueError):
            confirm_refusal(self.work, self.check)
        with self.assertRaises(ValueError):
            confirm_refusal(self.work, self.check | dict(boot='new'))
