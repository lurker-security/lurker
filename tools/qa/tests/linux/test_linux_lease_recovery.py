"""Do not retry a product open when its final helper check arrives late."""

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.linux.linux_lease_recovery import check_exit, confirm_terminal_exit, release_late_exit, stopped_create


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


class LateExitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.claim = dict(lock=dict(boot="host"), image="/original", source={"inode": 15})
        self.expected = dict(schema=1, pid=99999991, boot="host", state="absent",
                             original_absent=True, original_start_ticks=12)
        self.result = dict(log=str(self.root / "observed.log"), guardian=dict(pid=99999992),
                           process=dict(pid=99999993), loop_proof_processes=[self.expected])
        self.probe = self.root / "lease-absence-3"
        self.probe.mkdir(mode=0o700)
        atomic_json(self.root / "lease-absence-3-request.json", dict(lock=self.claim["lock"],
                    guardian=self.result["guardian"], helper=dict(pid=self.expected["pid"], start_ticks=12)))
        atomic_json(self.probe / "retained.json", dict(pid=99999994))
        self.output = self.probe / "stdout"
        atomic_json(self.output, dict(helper=self.expected))
        self.output.chmod(0o664)
        (self.probe / "stderr").touch(mode=0o600)

    def test_only_the_original_late_result_in_its_private_directory_is_valid(self):
        self.assertEqual(check_exit(self.result, self.claim), self.expected)
        self.probe.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "directory changed"):
            check_exit(self.result, self.claim)

    def test_replaced_error_log_blocks_release(self):
        error = self.probe / "stderr"
        error.unlink()
        error.symlink_to("/dev/null")
        with self.assertRaisesRegex(ValueError, "record changed"):
            check_exit(self.result, self.claim)

    def test_changed_helper_or_occupied_pid_blocks_release(self):
        with patch.object(Path, "exists", return_value=True), self.assertRaisesRegex(ValueError, "still in use"):
            check_exit(self.result, self.claim)
        atomic_json(self.output, dict(helper=self.expected | dict(original_start_ticks=11)))
        with self.assertRaisesRegex(ValueError, "late confirmation"):
            check_exit(self.result, self.claim)

    def test_only_a_matching_chain_can_authorize_close_and_retirement(self):
        state = dict(status="closed", next_phase=2, original_chain={"mounted": True}, current_chain=None)
        previous = dict(state=state, claim=self.claim)
        target = SimpleNamespace(output=self.root)
        request = dict(claim=self.claim, late_exit=self.result)
        steps = []

        def fixture(action):
            steps.append(action)
            if action == "observe-open-verify":
                chain = dict(image=self.claim["image"], source=self.claim["source"], mount={"id": 1})
                return previous | dict(state=state | dict(status="open", current_chain=chain))
            released = dict(kernel_loops=0, process_references=0)
            return previous | dict(state=state | dict(status="retired" if action == "retire" else "closed",
                                                      next_phase=3, release=released))

        with patch("lurker_lab.suites.linux.linux_lease_recovery.run", return_value=self.expected) as run:
            changed = fixture("observe-open-verify")
            changed["state"]["current_chain"]["image"] = "/other"
            with self.assertRaisesRegex(ValueError, "chain differs"):
                release_late_exit(target, "python", request, fixture, previous, changed)
            changed["state"]["current_chain"] = None
            with self.assertRaisesRegex(ValueError, "chain differs"):
                release_late_exit(target, "python", request, fixture, previous, changed)
            run.assert_not_called()
            steps.clear()
            release_late_exit(target, "python", request, fixture, previous, previous)
            self.assertEqual(steps, ["observe-open-verify", "observe-close-verify", "retire"])
            run.assert_called_once()
            compile(run.call_args.args[2], "recovery", "exec")
