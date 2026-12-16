import unittest

from lurker_lab.environment.receipt_changes import compare


class ReceiptChangeTests(unittest.TestCase):
    def test_new_verification_checks_are_distinct_from_changed_host_state(self):
        original = [{"id": "tool.git", "status": "ready", "observed": {"version": "1"}}]
        current = original + [{"id": "receipt.identity", "status": "ready"}, {"id": "packages.lock", "status": "ready"}]
        result = compare(original, current)
        self.assertEqual(result["drift"], [])
        self.assertEqual(result["capabilities_added"], ["receipt.identity", "packages.lock"])
        current[0] = {"id": "tool.git", "status": "blocked", "observed": {"version": None}}
        self.assertEqual(compare(original, current)["drift"], ["tool.git"])

    def test_removed_or_duplicate_checks_cannot_hide_a_change(self):
        records = [{"id": "host.fuse", "status": "ready"}]
        self.assertEqual(compare(records, [])["drift"], ["host.fuse"])
        self.assertEqual(compare(records, [])["capabilities_removed"], ["host.fuse"])
        for old, new in ((records * 2, records), (records, records * 2)):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                compare(old, new)


if __name__ == "__main__":
    unittest.main()
