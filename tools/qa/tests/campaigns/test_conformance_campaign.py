import unittest

from lurker_lab.suites.campaigns.conformance_campaign import conformance_recipe, proof_matches


class ConformanceProofTests(unittest.TestCase):
    def test_sqlite_wal_must_pass_in_the_application_step(self):
        recipe = conformance_recipe("openbsd", "sqlite")
        proof = {"name": "sqlite-full-wal", "status": "passed"}
        step = {"name": "application-io", "io_checks": [proof]}
        report = {"schema": 1, "source_commit": "a" * 40, "binary_sha256": "b" * 64,
                  "backend": "softraid", "cases": [step]}
        args = (recipe, "a" * 40, "b" * 64)
        self.assertTrue(proof_matches(report, *args))
        for checks in ([], [proof | {"status": "failed"}], [proof | {"name": "other"}]):
            step["io_checks"] = checks
            self.assertFalse(proof_matches(report, *args))
        with self.assertRaises(ValueError):
            proof_matches(report | {"backend": "other"}, *args)

    def test_worker_uses_frozen_scripts_and_only_the_assigned_privilege(self):
        from pathlib import Path
        from types import SimpleNamespace
        import tempfile
        from lurker_lab.common.records import sha256_file
        from lurker_lab.common.source import package_tools
        from lurker_lab.suites.campaigns.conformance_worker import campaign_args
        from test_planner import tool_identity

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "tools.zip"
            package_tools(archive, tool_identity())
            inputs = SimpleNamespace(tools_archive=archive, tools_sha256=sha256_file(archive), environment={"TMPDIR": temp},
                                     product={"commit": "a" * 40}, tools={"python": "/usr/bin/python3"})
            for host in ("openbsd", "debian", "freebsd"):
                case = SimpleNamespace(work=root / host, recipe=conformance_recipe(host, "sqlite"))
                case.work.mkdir()
                identity = SimpleNamespace(host_id=host, sudo="/usr/bin/sudo")
                argv = campaign_args(case, inputs, identity, "/installed/lurker")
                self.assertEqual(argv[0], "/usr/bin/python3" if host == "debian" else identity.sudo)
                self.assertEqual(argv[argv.index("--root") + 1], str(case.work) if host == "debian" else "/srv/build/lurker/protected/lab")
                self.assertIn("--worker-report", argv)
                self.assertIn("/installed/lurker", argv)
                self.assertEqual(argv[-2:], ["--backend", case.recipe["parameters"]["backend"]])
                self.assertTrue((case.work / "sqlite_campaign.py").is_file())

    def test_missing_or_reordered_steps_cannot_pass(self):
        from unittest.mock import Mock
        from lurker_lab.suites.campaigns.conformance_worker import check_steps

        case = Mock(recipe=conformance_recipe("openbsd", "sqlite"))
        steps = [{"name": name, "status": "passed"} for name in case.recipe["parameters"]["steps"]]
        for rows in (steps[:-1], steps[::-1], steps + steps):
            with self.assertRaises(ValueError):
                check_steps(case, {"cases": rows}, {})
        case.reset_mock()
        check_steps(case, {"cases": steps}, {})
        self.assertEqual(case.check.call_count, len(steps))

    def test_package_cycle_and_capabilities_are_host_specific(self):
        from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
        from lurker_lab.suites.planning.execution_order import execution_order
        from lurker_lab.suites.worker import required_capabilities

        for host, operation, identifier in (("openbsd", "sqlite", "C05"),
                                            ("debian", "sqlite", "C05")):
            catalog, rows = campaign_catalog([host], operation)
            ordered = execution_order(rows, catalog["recipes"])
            self.assertEqual([row["id"] for row in ordered], ["B05", identifier, "B06"])
            recipe = catalog["recipes"][ordered[1]["recipe_sha256"]]
            self.assertEqual(required_capabilities(recipe), {"fuse.device-access"} if host == "debian" else set())
        with self.assertRaises(ValueError):
            campaign_catalog(["macos"], "sqlite")
