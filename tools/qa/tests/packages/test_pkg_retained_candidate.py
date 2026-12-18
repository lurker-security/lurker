"""Check legacy PKG provenance against the original build and install receipts."""

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
from types import SimpleNamespace
import unittest

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.packages.pkg_retained_candidate import retained_pkg_package


HOST = "freebsd"
TREE = "a" * 40
PACKAGE = {"sha256": "b" * 64, "bytes": 123}


class RetainedPkgPackageTests(unittest.TestCase):
    def setUp(self):
        self.build_key = key_for(HOST, "B04")
        self.stage_path = "evidence/b04-staging-audit.json"
        self.package_path = "evidence/b05-candidate.pkg"
        self.audit_path = "evidence/b05-native-package-audit.json"
        self.native_path = "evidence/b05-native-pkg-inputs.json"
        self.prepare_path = "evidence/b05-package-prepare-observation.json"
        self.install_path = "evidence/b05-package-install-observation.json"
        self.source_path = "evidence/b05-source-identity.json"
        self.inventory = {"host": HOST, "os": "FreeBSD", "arch": "amd64", "release": "15.1-RELEASE-p8",
                          "round": "producer", "plan_sha256": "c" * 64, "product_commit": "d" * 40,
                          "suite_commit": "e" * 40, "profile_sha256": "f" * 64,
                          "packages": [{"kind": "installed", **PACKAGE}]}
        commit = self.inventory["product_commit"]
        stage_files = {f"bin/{name}": {"sha256": "1" * 64, "executable": True}
                       for name in ("lurker", "lurker-helper", "lurker-desktop")}
        stage_files.update({name: {"sha256": "a" * 64, "executable": False} for name in DESKTOP_PATHS})
        installed_files = {"usr/local/" + name: dict(value) for name, value in stage_files.items()}
        installed_files["usr/local/share/lurker/manifest.json"] = {"sha256": "2" * 64, "executable": False}
        self.stage = {"valid": True, "archive_sha256": "3" * 64, "source_commit": commit, "manifest_sha256": "2" * 64,
                      "manifest": {"source_commit": commit, "os": "FreeBSD", "architecture": "amd64", "files": stage_files}}
        self.build = {"key": self.build_key, "status": "PASS", "artifact_sha256": "3" * 64, "evidence": [self.stage_path]}
        self.receipt = {"key": key_for(HOST, "B05"), "status": "PASS", "artifact_sha256": PACKAGE["sha256"],
                        "evidence": [self.package_path, self.audit_path, self.native_path, self.prepare_path,
                                     self.install_path, self.source_path]}
        self.native = {"abi": "FreeBSD:15:amd64", "altabi": "freebsd:15:x86:64", "osreldate": "1501000",
                       "dependencies": {"fusefs-libs3": {"origin": "sysutils/fusefs-libs3", "version": "3.17"}}}
        self.audit = {"valid": True, "package": "lurker", "version": "0.1.0", "files": installed_files, **PACKAGE,
                      "abi": self.native["abi"], "dependencies": self.native["dependencies"]}
        self.prepare = {"ready": True, "transaction": "transaction", **PACKAGE}
        self.install = {"action": "install", "exit": 0, "transaction": "transaction",
                        "files": {"bytes_match": True, "admin_owned": True, "expected_files": len(installed_files)}}
        self.observations = {
            case_path(self.build_key): self.build, self.stage_path: self.stage, self.audit_path: self.audit,
            self.native_path: self.native, self.prepare_path: self.prepare, self.install_path: self.install,
            self.source_path: {"expected_commit": commit, "expected_tree": TREE},
        }
        self.bundle = SimpleNamespace(files={case_path(self.build_key): {}, self.package_path: PACKAGE},
                                      json=self.observations.__getitem__)

    def candidate(self):
        return retained_pkg_package(self.bundle, self.receipt, self.inventory, TREE)

    def test_original_package_and_native_installer_inputs(self):
        result = self.candidate()
        self.assertEqual(result["path"], self.package_path)
        self.assertEqual(result["sha256"], PACKAGE["sha256"])
        self.assertEqual(result["files"], self.audit["files"])
        self.assertEqual(result["native"], self.native | {"system": "FreeBSD"})

    def test_incomplete_legacy_record_does_not_supply_a_candidate(self):
        self.receipt["evidence"].remove(self.prepare_path)
        self.assertIsNone(self.candidate())

    def test_package_must_be_the_verified_installed_artifact(self):
        self.audit["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "differs from its verified build"):
            self.candidate()

    def test_stage_must_be_the_original_product(self):
        self.stage["source_commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "requires the verified stage"):
            self.candidate()

    def test_preparation_must_be_the_original_package_transaction(self):
        self.install["transaction"] = "another-transaction"
        with self.assertRaisesRegex(ValueError, "lacks the original verified installed file"):
            self.candidate()
