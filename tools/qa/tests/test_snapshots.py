import copy
from dataclasses import replace
import unittest

from lurker_lab.suites.classification import CaseResult, HostEvidence, unavailable
from lurker_lab.suites.snapshots import exit_code, results_record, snapshot_record
from test_schema import key, plan


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan()
        second = copy.deepcopy(self.plan["plan"][0])
        second.update(host="ubuntu", key=key(host="ubuntu"))
        self.plan["hosts"].append("ubuntu")
        self.plan["plan"].append(second)
        self.snapshot = {"schema": 1, "round": self.plan["round"], "revision": 1,
                         "plan_sha256": "1" * 64, "cutoff": self.plan["created"],
                         "inputs": [{"host": "debian", "manifest_sha256": "2" * 64, "transfer": "verified", "reason": "ok"},
                                    {"host": "ubuntu", "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}]}
        self.evidence = [HostEvidence("debian", {"cleanup": "clean"}, (CaseResult(key(), "PASS", "ok"),), "2" * 64),
                         unavailable(self.plan, "ubuntu")]

    def render(self, scope="round"):
        return results_record(self.plan, "1" * 64, self.snapshot, self.evidence, scope)

    def test_in_place_functional_verdict_never_awards_lifecycle_credit(self):
        self.plan.update(schema=3, hosts=["debian"])
        self.snapshot.update(schema=2, inputs=self.snapshot["inputs"][:1])
        cases = (CaseResult("debian/B05", "BLOCKED", "setup"),
                 CaseResult("debian/B06", "BLOCKED", "dependency"),
                 CaseResult("debian/S01", "PASS", "ok"))
        self.plan["plan"] = [dict(host="debian", key=c.key, id=c.key.split("/")[1], requires=["debian/B05"])
                             for c in cases]
        self.evidence = [replace(self.evidence[0], cases=cases, reused=True)]
        result = self.render()
        self.assertEqual((result["functional_verdict"], result["verdict"]), ("PASS", "INCOMPLETE"))
        self.assertEqual(result["counts"]["BLOCKED"], 2)
        self.assertEqual(result["cases"][1]["detail"], "Requires debian/B05 (BLOCKED)")
        self.evidence[0] = replace(self.evidence[0], reused=False)
        self.assertEqual(self.render()["functional_verdict"], "INCOMPLETE")
        for status, expected in (("FAIL", "FAIL"), ("ERROR", "INCOMPLETE"), ("BLOCKED", "INCOMPLETE")):
            changed = cases[:2] + (replace(cases[2], status=status),)
            self.evidence[0] = replace(self.evidence[0], cases=changed, reused=True)
            self.assertEqual(self.render()["functional_verdict"], expected)

    def test_pending_worker_binds_running_case_to_host_and_never_awards_credit(self):
        from lurker_lab.suites.classification import pending_cases
        self.plan.update(schema=3, hosts=["debian"])
        self.plan["plan"] = self.plan["plan"][:1]
        observation = dict(host="debian", transfer="pending", reason="AWAITING_RECEIPT",
                           manifest_sha256=None, current_key=key(), updated=self.plan["created"])
        self.snapshot.update(schema=2, inputs=[observation])
        self.evidence = [pending_cases(self.plan, "debian", key())]
        result = self.render()
        self.assertEqual((result["verdict"], result["counts"]["RUNNING"]), ("INCOMPLETE", 1))
        self.assertIn(observation["updated"], result["cases"][0]["detail"])
        observation.update(current_key=key(host="ubuntu"))
        with self.assertRaisesRegex(ValueError, "outside"):
            self.render()

    def test_round_and_host_totals_share_classified_keys(self):
        result = self.render()
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertEqual(result["counts"]["planned"], 2)
        self.assertEqual(result["counts"]["PASS"], 1)
        self.assertEqual(result["counts"]["MISSING"], 1)
        self.assertEqual(self.render("debian")["verdict"], "PASS")
        for status in ("PASS", "FAIL", "BLOCKED", "MISSING", "INVALID"):
            self.assertEqual(result["counts"][status], sum(host["counts"][status] for host in result["hosts"]))
        self.evidence[0] = replace(self.evidence[0], cases=(CaseResult(key(), "FAIL", "assertion"),))
        self.assertEqual(self.render()["verdict"], "FAIL")
        self.assertEqual(self.render()["counts"]["MISSING"], 1)

    def test_replay_is_pure_and_verdict_exit_codes_are_fixed(self):
        before = copy.deepcopy(self.snapshot)
        self.assertEqual(self.render(), self.render())
        self.assertEqual(self.snapshot, before)
        self.assertEqual([exit_code(value) for value in ("PASS", "FAIL", "INCOMPLETE")], [0, 1, 2])

    def test_snapshot_rejects_changed_identity_duplicate_inputs_and_unverified_credit(self):
        for change in ({"schema": True}, {"revision": 0}, {"revision": True}, {"plan_sha256": "3" * 64},
                       {"cutoff": "2026-12-06T00:00:00Z"}, {"inputs": []}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                snapshot_record(dict(self.snapshot, **change), self.plan, "1" * 64)
        self.evidence[1] = HostEvidence("ubuntu", {"cleanup": "clean"}, (CaseResult(key(host="ubuntu"), "PASS", "ok"),))
        with self.assertRaisesRegex(ValueError, "unverified"):
            self.render()

    def test_missing_manifest_and_changed_case_set_are_invalid(self):
        self.evidence[0] = replace(self.evidence[0], manifest_sha256="3" * 64)
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.render()
        self.evidence[0] = replace(self.evidence[0], manifest_sha256="2" * 64, cases=())
        with self.assertRaisesRegex(ValueError, "selection"):
            self.render()


if __name__ == "__main__":
    unittest.main()
