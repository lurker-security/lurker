"""Do not retry a product open when its final helper check arrives late."""

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.linux.linux_lease_recovery import check_exit, release_late_exit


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
