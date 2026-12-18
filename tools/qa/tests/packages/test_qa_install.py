from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.packages.qa_install import install_assignment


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
        with self.assertRaises(CaseBlocked):
            install_assignment(self.case, self.context)
        self.assertEqual(self.context["state"]["verified_installation_lock"], self.context["lock"])
        self.install.assert_not_called()
        self.case.check.assert_not_called()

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
