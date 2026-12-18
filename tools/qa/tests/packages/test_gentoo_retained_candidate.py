"""Check which verified historical Gentoo receipts can identify a package."""

import unittest
from types import SimpleNamespace

from lurker_lab.suites.packages.gentoo_retained_candidate import retained_gentoo_package
from lurker_lab.common.formats.linux_payload import PUBLIC


class RetainedGentooPackageTests(unittest.TestCase):
    def setUp(self):
        archive = "evidence/b05-candidate.gentoo.tar.gz"
        audit_name = "evidence/b05-native-package-audit.json"
        observation = "evidence/b05-package-install-observation.json"
        self.receipt = {"status": "PASS", "evidence": [archive, audit_name, observation], "artifact_sha256": "a" * 64}
        self.inventory = {
            "host": "gentoo", "os": "Linux", "arch": "x86_64", "release": "6.18.65",
            "round": "producer", "plan_sha256": "b" * 64, "product_commit": "c" * 40,
            "suite_commit": "d" * 40, "profile_sha256": "e" * 64,
            "packages": [{"kind": "installed", "sha256": "a" * 64}],
        }
        required = PUBLIC | {f"usr/lib/lurker/bin/{name}" for name in ("lurker", "lurker-helper", "lurker-desktop")}
        required.add("usr/lib/lurker/share/lurker/manifest.json")
        installed_files = {name: {"sha256": "b" * 64, "executable": "/bin/" in name} for name in required}
        for public in ("lurker", "lurker-desktop"):
            installed_files["usr/bin/" + public] = {"symlink": "../lib/lurker/bin/" + public}
        self.audit = {
            "sha256": "a" * 64, "source_commit": "c" * 40, "architecture": "x86_64", "bytes": 131,
            "version": "0.1.0", "files": installed_files, "valid": True, "recipe_exact": True,
            "distfile": {"sha256": "f" * 64}, "metadata": {"dependencies": [">=sys-libs/glibc-2.43"]},
        }
        self.install = {
            "sha256": "a" * 64, "stage": "installed", "action": "install", "exit": 0,
            "path": "/usr/lib/lurker/bin/lurker", "portage": {
                "distfile": {"sha256": "f" * 64}, "atom": "=app-crypt/lurker-0.1.0::lurker-local",
            },
            "files": {"bytes_match": True, "admin_owned": True, "expected_files": len(installed_files)},
        }
        self.bundle = SimpleNamespace(files={archive: {"sha256": "a" * 64, "bytes": 131}},
                                      json={observation: self.install, audit_name: self.audit}.__getitem__)

    def candidate(self):
        return retained_gentoo_package(self.bundle, self.receipt, self.inventory, "0" * 40)

    def test_bind_saved_package_to_native_installation_record(self):
        self.assertEqual(self.candidate()["native"], {
            "architecture": "x86_64", "distribution": "gentoo", "glibc_floor": "2.43", "source_commit": "c" * 40,
        })

    def test_missing_old_evidence_cannot_claim_candidate(self):
        self.receipt["evidence"].pop()
        self.assertIsNone(self.candidate())

    def test_changed_receipt_cannot_substitute_another_package(self):
        self.install["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "differs from the verified B05"):
            self.candidate()

    def test_unverified_installed_bytes_reject_candidate(self):
        self.install["files"]["bytes_match"] = False
        with self.assertRaisesRegex(ValueError, "installed file inventory"):
            self.candidate()

    def test_wrong_portage_distfile_rejects_candidate(self):
        self.install["portage"]["distfile"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "different Portage distfile"):
            self.candidate()
