import copy
import unittest

from lurker_lab.suites.receipts import host_record, receipt
from test_schema import plan


def observations():
    frozen = plan()
    row = frozen["plan"][0]
    assertions = [{"id": "compile", "comparison": "exact", "expected": {"exit": 0}}]
    value = {"schema": 1, "round": frozen["round"], "host": "debian", "key": row["key"],
             "plan_sha256": "1" * 64, "recipe_sha256": row["recipe_sha256"],
             "artifact_sha256": None, "status": "PASS", "reason": "ok",
             "started": frozen["created"], "ended": frozen["created"], "duration_ms": 0,
             "steps": [{"id": "compile", "argv": ["cargo", "check"], "exit": 0,
                        "duration_ms": 0, "expected": {"exit": 0}, "observed": {"exit": 0},
                        "status": "PASS", "log": "logs/compile.txt"}],
             "cleanup": "not-needed", "evidence": []}
    return frozen, row, assertions, value


class ReceiptTests(unittest.TestCase):
    def check(self, value, frozen=None, row=None, assertions=None):
        default_frozen, default_row, default_assertions, _ = observations()
        return receipt(value, row or default_row, frozen or default_frozen, "1" * 64,
                       assertions or default_assertions)

    def test_pass_and_first_failure_are_measured(self):
        frozen, row, assertions, value = observations()
        self.assertIs(self.check(value), value)
        value.update(status="FAIL", reason="assertion")
        value["steps"][0].update(exit=1, observed={"exit": 1}, status="FAIL")
        self.assertIs(self.check(value), value)
        value.update(status="PASS", reason="ok")
        with self.assertRaises(ValueError):
            self.check(value)

    def test_short_failure_stops_at_first_failed_assertion(self):
        frozen, row, assertions, value = observations()
        row["assertions"].append("second")
        assertions.append({"id": "second", "comparison": "exact", "expected": True})
        value.update(status="FAIL", reason="assertion")
        value["steps"][0].update(observed={"exit": 1}, status="FAIL", exit=1)
        self.check(value, frozen, row, assertions)
        extra = dict(value["steps"][0], id="second", expected=True, observed=True, status="PASS")
        value["steps"].append(extra)
        with self.assertRaisesRegex(ValueError, "continued"):
            self.check(value, frozen, row, assertions)

    def test_blocked_requires_probe_evidence(self):
        _, _, _, value = observations()
        value.update(status="BLOCKED", reason="setup", started=None, steps=[])
        with self.assertRaisesRegex(ValueError, "probe evidence"):
            self.check(value)
        value["evidence"] = ["evidence/setup.json"]
        self.check(value)
        value["steps"] = observations()[3]["steps"]
        value["steps"][0].update(observed={"exit": 1}, status="FAIL")
        with self.assertRaisesRegex(ValueError, "erased"):
            self.check(value)

    def test_rejects_malformed_or_misidentified_receipts(self):
        changes = [lambda v: v.update(host="ubuntu"), lambda v: v.update(schema=True),
                   lambda v: v.update(extra=1), lambda v: v.update(duration_ms=True),
                   lambda v: v.update(steps=[]), lambda v: v.update(started=None),
                   lambda v: v["steps"][0].update(id="other"),
                   lambda v: v["steps"][0].update(expected={"exit": 1}),
                   lambda v: v["steps"][0].update(log="../../secret"),
                   lambda v: v["steps"][0].update(exit=True),
                   lambda v: v.update(artifact_sha256="debug"),
                   lambda v: v.update(ended="2026-12-06T00:00:00Z")]
        for mutate in changes:
            value = observations()[3]
            mutate(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check(value)

    def test_cleanup_failure_and_timeout_remain_failures(self):
        value = observations()[3]
        value.update(status="FAIL", reason="cleanup", cleanup="retained")
        self.check(value)
        value["cleanup"] = "clean"
        with self.assertRaises(ValueError):
            self.check(value)
        value.update(reason="timeout", cleanup="retained")
        value["steps"][0].update(exit=None, observed={"exit": None}, status="FAIL")
        self.check(value)

    def test_host_identity_and_cleanup_inventory(self):
        frozen = plan()
        value = {"schema": 1, "round": frozen["round"], "host": "debian", "plan_sha256": "1" * 64,
                 "os": "Linux", "release": "13.8", "arch": "x86_64", "kernel": "6.12",
                 "boot_ids": ["native-boot-id"], "login_uid": 1300,
                 "started": frozen["created"], "ended": frozen["created"],
                 "profile_sha256": "2" * 64, "setup_sha256": "3" * 64,
                 "product_commit": frozen["product_commit"], "suite_commit": frozen["suite_commit"],
                 "tools": [], "packages": [], "cleanup": "clean", "retained": []}
        self.assertIs(host_record(value, frozen, "debian", "1" * 64), value)
        for change in ({"login_uid": 0}, {"boot_ids": []}, {"product_commit": "4" * 40},
                       {"retained": ["mount:123"]}, {"extra": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                host_record(dict(value, **change), frozen, "debian", "1" * 64)


if __name__ == "__main__":
    unittest.main()
