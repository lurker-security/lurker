import unittest

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.linux.debian_ufs2_recipe import debian_ufs2_recipe
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


class DebianUfs2RecipeTests(unittest.TestCase):
    def test_selects_the_installed_deb_helper_and_corrected_ufs2(self):
        recipe = debian_ufs2_recipe()
        self.assertEqual(recipe["operation"], "debian-ufs2-helper")
        self.assertEqual(recipe["requires"], [key_for("debian", "B05")])
        self.assertEqual(recipe["artifact_kind"], "installed")
        parameters = recipe["parameters"]
        self.assertEqual(parameters["frontend"], "helper")
        self.assertEqual(parameters["filesystem_option"], "ufs2")
        self.assertEqual(parameters["driver_capability"], "host.linux-ufs2")
        self.assertEqual(parameters["formatter"], "makefs-freebsd")
        self.assertEqual(parameters["profile"]["native_filesystem"], "fuse-ufs")
        self.assertEqual(parameters["create_selection"], "explicit-native-cli")
        self.assertEqual(parameters["create_input_channel"], "private-hidden-terminal")
        self.assertEqual(parameters["input_channel"], "private-json-pipe")

    def test_reopen_and_caller_assertions_are_inherited_from_s04(self):
        assertions = [step["id"] for step in debian_ufs2_recipe()["assertions"]]
        original = [step["id"] for step in storage_smoke_recipe("debian", "S04")["assertions"]]
        helper_response = {"create-response-json-valid", "create-response-ok",
                           "create-response-error-absent", "create-stderr-empty"}
        self.assertEqual(assertions, original[:1] + [
            "installed-deb-match", "corrected-ufs2-driver-match", "ufs-formatter-ready",
        ] + [name for name in original[1:] if name not in helper_response])
        self.assertIn("open-append-caller-match", assertions)
        self.assertIn("open-verify-source-chain-match", assertions)
        self.assertIn("close-verify-native-resources-released", assertions)
        self.assertEqual(storage_smoke_recipe("debian", "S04")["parameters"]["profile"]["filesystem"], "btrfs")
