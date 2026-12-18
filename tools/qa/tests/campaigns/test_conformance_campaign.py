import unittest

from lurker_lab.suites.campaigns.conformance_campaign import DESCRIPTOR, conformance_recipe, proof_matches


class ConformanceProofTests(unittest.TestCase):
    def setUp(self):
        self.base = {"schema": 1, "source_commit": "a" * 40, "binary_sha256": "b" * 64, "backend": "raid1c"}
        self.inputs = ("a" * 40, "b" * 64, 501)

    def test_restore_both_payload_reads_and_descriptor(self):
        recipe = conformance_recipe("openbsd", DESCRIPTOR)
        report = self.base | dict(original_sha256="1" * 64, explicit_sha256="1" * 64, auto_sha256="1" * 64,
                                  restored_descriptor_sha256="2" * 64)
        self.assertTrue(proof_matches(report, recipe, *self.inputs))
        for key in ("explicit_sha256", "auto_sha256", "original_sha256", "restored_descriptor_sha256"):
            self.assertFalse(proof_matches(report | {key: None if key != "restored_descriptor_sha256" else ""},
                                           recipe, *self.inputs))
        with self.assertRaises(ValueError):
            proof_matches(report | {"binary_sha256": "0" * 64}, recipe, *self.inputs)

    def test_profile_must_be_read_by_the_login_user_with_same_browser(self):
        recipe = conformance_recipe("openbsd", "firefox")
        profile = dict(uid=501, sha256="4" * 64, read_sha256="3" * 64, write_sha256="3" * 64)
        self.assertTrue(proof_matches(self.base | {"firefox": profile}, recipe, *self.inputs, "4" * 64))
        for change in ({"uid": 0}, {"read_sha256": "5" * 64}, {"sha256": "6" * 64}):
            self.assertFalse(proof_matches(self.base | {"firefox": profile | change}, recipe, *self.inputs, "4" * 64))
        with self.assertRaises(ValueError):
            conformance_recipe("macos", "firefox")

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
            browser = root / "firefox"
            browser.write_bytes(b"fixture")
            browser.chmod(0o700)
            for host, name in (("openbsd", DESCRIPTOR), ("debian", "firefox"), ("freebsd", "firefox")):
                case = SimpleNamespace(work=root / host, recipe=conformance_recipe(host, name))
                case.work.mkdir()
                identity = SimpleNamespace(host_id=host, sudo="/usr/bin/sudo")
                from unittest.mock import patch
                scope = "lurker_lab.suites.campaigns.conformance_worker."
                with (patch(scope + "system_python", return_value="/native/python") as system,
                      patch(scope + "administrator_file", return_value=("/native/firefox", sha256_file(browser))) as check):
                    argv, browser_sha, control = campaign_args(case, inputs, identity, "/installed/lurker", {"PATH": temp})
                self.assertEqual(system.called, host != "debian")
                self.assertEqual(check.called, host == "freebsd")
                if host == "debian":
                    self.assertIsNone(control)
                else:
                    import json
                    self.assertEqual(argv[3:8], ["/native/python", "-I", "-S", "-B", "-c"])
                    self.assertNotIn(temp, str(argv))
                    self.assertIn("test-backends.py", json.loads(control))
                    self.assertEqual("test-openbsd-raid1c.py" in json.loads(control), host == "openbsd")
                self.assertEqual(argv[0], "/usr/bin/python3" if host == "debian" else identity.sudo)
                self.assertEqual(argv[argv.index("--root") + 1], temp if host == "debian" else "/tmp")
                self.assertIn("--worker-report", argv)
                self.assertIn("/installed/lurker", argv)
                self.assertEqual("--descriptor-recovery" in argv, name == DESCRIPTOR)
                self.assertEqual(browser_sha, None if name == DESCRIPTOR else sha256_file(browser))
                self.assertEqual((case.work / "test-backends.py").is_file(), host == "debian")

    def test_missing_or_reordered_steps_cannot_pass(self):
        from unittest.mock import Mock
        from lurker_lab.suites.campaigns.conformance_worker import check_steps

        case = Mock(recipe=conformance_recipe("openbsd", DESCRIPTOR))
        steps = [{"name": name, "status": "passed"} for name in case.recipe["parameters"]["steps"]]
        for rows in (steps[:-1], steps[::-1], steps + steps):
            with self.assertRaises(ValueError):
                check_steps(case, {"cases": rows}, {})
        case.reset_mock()
        check_steps(case, {"cases": steps}, {})
        self.assertEqual(case.check.call_count, 10)

    def test_package_cycle_and_capabilities_are_host_specific(self):
        from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
        from lurker_lab.suites.planning.execution_order import execution_order
        from lurker_lab.suites.worker import required_capabilities

        for host, operation, identifier in (("openbsd", DESCRIPTOR, "C04"), ("openbsd", "firefox", "C05"),
                                            ("debian", "firefox", "C05")):
            catalog, rows = campaign_catalog([host], operation)
            ordered = execution_order(rows, catalog["recipes"])
            self.assertEqual([row["id"] for row in ordered], ["B05", identifier, "B06"])
            recipe = catalog["recipes"][ordered[1]["recipe_sha256"]]
            self.assertEqual(required_capabilities(recipe), {"fuse.device-access"} if host == "debian" else set())
        with self.assertRaises(ValueError):
            campaign_catalog(["debian"], DESCRIPTOR)
