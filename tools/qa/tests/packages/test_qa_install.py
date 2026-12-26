from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.packages.qa_install import (install_assignment, installation_id, restore_assignment,
                                                  restore_interrupted)


class DirectInstallationTests(unittest.TestCase):
    def setUp(self):
        self.case = Mock(work=Path("/work"), retained=[], plan_sha256="d" * 64, planned={"key": "debian/B05"})
        self.case.block.side_effect = CaseBlocked("setup")
        package = dict(sha256="f" * 64, bytes=321, path="debian/native.deb", version="1.2.3", product_commit=None,
                       host="debian", os="Linux", arch="x86_64", files={"bin": {}}, native={"architecture": "amd64"})
        identity = SimpleNamespace(host_id="debian", system="Linux", arch="x86_64", distribution="debian")
        self.context = dict(assignment=package, packages="/packages", lock={"token": "test"}, identity=identity,
                            inputs=SimpleNamespace(product={}), state={"artifacts": []})
        prefix = "lurker_lab.suites.packages.qa_install."
        self.inspect = self.enterContext(patch(prefix + "inspect_assignment", return_value=package))
        self.existing = self.enterContext(patch(prefix + "existing_installation"))
        self.install = self.enterContext(patch(prefix + "native_install"))

    def test_mac_audit_resolves_only_the_system_alias(self):
        from tempfile import TemporaryDirectory
        from lurker_lab.suites.packages.qa_install import mac_site_directory
        with TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            (base / 'site').mkdir()
            (base / 'linked').symlink_to(base / 'site')
            resolve = Path.resolve
            def aliased(path, **kwargs):
                return base if path == Path('/srv') else resolve(path, **kwargs)
            with patch.object(Path, 'resolve', aliased):
                self.assertEqual(mac_site_directory(Path('/srv/site')), base / 'site')
                with self.assertRaises(ValueError):
                    mac_site_directory(Path('/srv/linked'))

    def test_absent_uses_inspected_file(self):
        self.existing.return_value = {}, {"bytes_match": False, "admin_owned": False}
        install_assignment(self.case, self.context)
        self.install.assert_called_once()
        self.assertEqual(self.context["state"]["candidate"]["path"], Path("/packages/debian/native.deb"))

    def test_matching_installation_never_claims_installer_success(self):
        self.existing.return_value = {"path": "/usr/bin/lurker"}, {"bytes_match": True, "admin_owned": True}
        install_assignment(self.case, self.context)
        self.assertEqual(self.context["state"]["verified_installation_lock"], self.context["lock"])
        self.install.assert_not_called()
        self.assertEqual([call.args for call in self.case.check.call_args_list], [
            ("initial-installation-restorable", True), ("candidate-ready", True),
            ("installed-bytes-match", True), ("installed-admin-owned", True)])
        with patch("lurker_lab.suites.packages.qa_install.installed_package_unchanged",
                   return_value=self.existing.return_value[1]), patch(
                   "lurker_lab.suites.packages.deb_install.native_action") as action:
            restore_assignment(self.case, self.context)
        action.assert_not_called()
        self.assertEqual(self.case.cleanup, "clean")
        self.case.check.assert_called_with("initial-installation-restored", True)
        self.context["lock"] = {"token": "changed"}
        with self.assertRaisesRegex(ValueError, "ownership"):
            restore_assignment(self.case, self.context)

    def test_restore_uses_only_probe_and_restore(self):
        state = self.context["state"]
        state.update(candidate=self.context["assignment"], package_transaction={"id": "owned", "restored": False})
        probe = dict(transaction="owned", action="probe", candidate_processes=[])
        operation = dict(exit=0, argv=[], duration_ms=1, published_log=None, retained=[])
        with patch("lurker_lab.suites.packages.deb_install.native_action",
                   side_effect=[(operation, probe, 0), (operation, {"initial_restored": True}, 0)]) as action:
            restore_assignment(self.case, self.context)
        self.assertEqual([call.args[4] for call in action.call_args_list], ["probe", "restore"])
        self.assertTrue(action.call_args.kwargs["cleanup"])
        self.assertTrue(state["package_transaction"]["restored"])
        self.assertEqual(self.case.cleanup, "clean")

    def test_native_install_records_readiness_with_the_actual_exit(self):
        from lurker_lab.suites.packages.package_lifecycle import check_command
        self.case.recipe = {"operation": "admit-product"}
        command = dict(exit=0, argv=["install"], status="completed", duration_ms=1, published_log=None)
        for code in (0, None, 1, False):
            check_command(self.case, "candidate-install-exit", command, code)
            self.assertEqual(self.case.check.call_args.args, ("candidate-ready", type(code) is int and code == 0))
            self.assertEqual(self.case.check.call_args.kwargs["exit_value"], 0)

    def test_interrupted_private_case_restores_only_the_admitted_package(self):
        package = self.context["assignment"]
        self.case.artifact_sha256 = package["sha256"]
        admission = dict(key="debian/B05", status="PASS", plan_sha256=self.case.plan_sha256,
                         artifact_sha256=package["sha256"])
        mode = dict(mode="install-supplied-package", sha256=package["sha256"])
        original = installation_id(self.case.plan_sha256, admission["key"])
        probe = dict(transaction=original, action="probe", candidate_processes=[])
        command = dict(exit=0, argv=[], duration_ms=1, published_log=None, retained=[])
        with patch("lurker_lab.suites.packages.deb_install.native_action",
                   side_effect=[(command, probe, 0), (command, {"initial_restored": True}, 0)]) as action:
            for change in (dict(status="FAIL"), dict(plan_sha256="changed"), dict(artifact_sha256="changed")):
                with self.assertRaises(ValueError):
                    restore_interrupted(self.case, self.context, admission | change, package, mode)
            action.assert_not_called()
            restore_interrupted(self.case, self.context, admission, package, mode)
        self.assertEqual([call.args[4] for call in action.call_args_list], ["probe", "restore"])
        self.assertEqual(self.context["state"]["package_transaction"],
                         dict(id=original, lock=self.context["lock"], restored=True))
        self.install.assert_not_called()

    def test_interrupted_case_preserves_a_preexisting_installation(self):
        package = self.context["assignment"]
        self.case.artifact_sha256 = package["sha256"]
        admission = dict(status="PASS", plan_sha256=self.case.plan_sha256, artifact_sha256=package["sha256"])
        mode = dict(mode="verified-in-place", sha256=package["sha256"])
        files = dict(bytes_match=True, admin_owned=True)
        self.existing.return_value = {"path": "/usr/bin/lurker"}, files
        with patch("lurker_lab.suites.packages.qa_install.installed_package_unchanged", return_value=files), \
                patch("lurker_lab.suites.packages.deb_install.native_action") as action:
            restore_interrupted(self.case, self.context, admission, package, mode)
        self.assertEqual(self.case.cleanup, "clean")
        action.assert_not_called()
        self.install.assert_not_called()

    def test_invalid_package_stops_before_install(self):
        self.inspect.side_effect = ValueError("unexpected payload")
        with self.assertRaises(CaseBlocked):
            install_assignment(self.case, self.context)
        self.existing.assert_not_called()
        self.install.assert_not_called()

    def test_uncertain_probe_retains_lock(self):
        self.inspect.side_effect = NativeProbeTimeout({"pid": 123})
        with self.assertRaises(NativeProbeTimeout):
            install_assignment(self.case, self.context)
        self.assertEqual(self.case.retained[0]["activity"], {"pid": 123})
        self.assertEqual(self.case.cleanup, "unknown")
        self.install.assert_not_called()
