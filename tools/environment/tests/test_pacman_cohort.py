import unittest

from lurker_lab.environment.pacman_cohort import bootstrap_log, package_list, verify


class PacmanCohortTests(unittest.TestCase):
    def test_accept_full_upgrade_with_new_dependencies_and_unmodified_packages(self):
        before = {"python": "3.14-1", "bash": "5.3-1"}
        planned = {"python": "3.15-1", "git": "2.56-2", "perl": "5.44-1"}
        after = before | planned
        self.assertEqual(verify(before, planned, after)["accepted"], after)
        self.assertEqual(package_list("pango 1:1.59.0-1\n"), {"pango": "1:1.59.0-1"})

    def test_reject_wrong_versions_unknown_changes_and_unplanned_removals(self):
        before, planned = {"python": "3.14-1", "bash": "5.3-1"}, {"python": "3.15-1"}
        for after in (before, before | planned | {"foreign": "1"}, {"python": "3.15-1"}, {}):
            with self.subTest(after=after), self.assertRaises(ValueError):
                verify(before, planned, after)
        for data in ("bash 1\nbash 2\n", ":: Starting upgrade\n", "bash\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                package_list(data)

    def test_bootstrap_audit_requires_one_complete_record_of_each_phase(self):
        sections = {"BEFORE": "bash 5.3-1\n", "PLAN": "git 2.56-2\n", "AFTER": "bash 5.3-1\ngit 2.56-2\n"}
        data = b"native setup messages\n" + "".join("LURKER_LAB_PACMAN_" + name + "\n" + body + "LURKER_LAB_PACMAN_END_" + name + "\n"
                                                    for name, body in sections.items()).encode()
        self.assertEqual(bootstrap_log(data)["accepted"], {"bash": "5.3-1", "git": "2.56-2"})
        for invalid in (data + data, data.replace(b"LURKER_LAB_PACMAN_END_PLAN", b"absent")):
            with self.assertRaisesRegex(ValueError, "boundaries"):
                bootstrap_log(invalid)


if __name__ == "__main__":
    unittest.main()
