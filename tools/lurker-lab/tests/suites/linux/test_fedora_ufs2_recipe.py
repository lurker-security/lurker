import unittest

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.linux.fedora_ufs2_recipe import fedora_ufs2_recipe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


class FedoraUfs2RecipeTests(unittest.TestCase):
    def test_case_selects_the_verified_rpm_and_corrected_ufs2_file_route(self):
        recipe = fedora_ufs2_recipe()
        self.assertEqual(case_key(recipe["key"])[:7],
                         ["fedora", "D04", "luks", "ufs2", "container", "file", "mixed"])
        self.assertEqual(recipe["requires"], [key_for("fedora", "B05")])
        self.assertEqual(recipe["artifact_kind"], "installed")
        self.assertEqual(recipe["parameters"]["package_format"], "rpm")
        self.assertEqual(recipe["parameters"]["driver_capability"], "host.linux-ufs2")
        self.assertEqual(recipe["parameters"]["filesystem_option"], "ufs2")
        self.assertFalse(recipe["parameters"]["force"])

    def test_driver_admission_precedes_namespace_and_reopen_verification(self):
        assertions = fedora_ufs2_recipe()["assertions"]
        names = [step["id"] for step in assertions]
        self.assertEqual(len(names), len(set(names)))
        self.assertLess(names.index("installed-rpm-match"), names.index("create-completed"))
        self.assertLess(names.index("corrected-ufs2-driver-match"), names.index("create-completed"))
        start = names.index("namespace-protected-before")
        self.assertEqual(names[start:start + len(NAMESPACE_ACTIONS)],
                         ["namespace-" + action for action in NAMESPACE_ACTIONS])
        exit_step = assertions[names.index("namespace-worker-exit")]
        self.assertEqual(exit_step["expected"], 0)
        self.assertLess(names.index("namespace-worker-exit"), names.index("close-write-completed"))
        self.assertLess(names.index("close-write-native-resources-released"), names.index("open-append-completed"))
        self.assertLess(names.index("payload-verify-phase-complete"), names.index("cleanup-complete"))

    def test_default_fedora_storage_keeps_its_btrfs_profile(self):
        recipe = fedora_ufs2_recipe()
        recipe["parameters"]["profile"]["filesystem"] = "foreign"
        self.assertEqual(fedora_ufs2_recipe()["parameters"]["profile"]["filesystem"], "ufs2")
        default = storage_smoke_recipe("fedora", "S03")
        self.assertEqual(default["parameters"]["profile"]["filesystem"], "btrfs")
