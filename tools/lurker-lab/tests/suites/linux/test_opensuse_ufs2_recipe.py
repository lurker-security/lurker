import unittest

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.linux.opensuse_ufs2_recipe import opensuse_ufs2_recipe
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe, storage_smoke_recipe
from lurker_lab.suites.worker import required_capabilities


class OpenSuseUfs2RecipeTests(unittest.TestCase):
    def test_case_freezes_ufs2_and_keeps_checks_before_normal_close(self):
        recipe = opensuse_ufs2_recipe("opensuse")
        self.assertEqual(recipe["key"], "opensuse/D05/luks/ufs2/container/file/mixed/cli/passphrase/aes/default")
        self.assertEqual(recipe["requires"], [key_for("opensuse", "B05")])
        self.assertEqual(recipe, storage_case_recipe("opensuse", "D05"))
        self.assertEqual(required_capabilities(recipe), {
            "kernel.module.dm_crypt", "kernel.module.fuse", "kernel.module.ufs", "host.linux-ufs2",
        })
        self.assertEqual(recipe["parameters"]["filesystem_option"], "ufs2")
        self.assertEqual(recipe["parameters"]["profile"]["native_filesystem"], "fuse-ufs")
        identifiers = [step["id"] for step in recipe["assertions"]]
        self.assertEqual(identifiers[:5], [
            "installed-artifact-match", "leap-rpm-installed", "ufs-module-cohort-match",
            "corrected-ufs2-driver-match", "ufs-formatter-ready",
        ])
        index = identifiers.index("payload-verify-source-chain-stable")
        self.assertEqual(identifiers[index + 1:index + 4], [
            "reopened-ufs2-owner-access", "reopened-ufs2-unrelated-access-denied",
            "close-verify-installed-source-match",
        ])
        self.assertEqual(storage_smoke_recipe("opensuse", "S03")["parameters"]["profile"]["filesystem"], "btrfs")

    def test_case_requires_its_assigned_distribution(self):
        with self.assertRaisesRegex(ValueError, "openSUSE"):
            opensuse_ufs2_recipe("fedora")
