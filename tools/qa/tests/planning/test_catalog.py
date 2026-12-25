import hashlib
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.planning.catalog import (PILOT_IDS, WORKSPACE, allowed_skips, pilot_catalog,
                                       pilot_recipes, qualification_catalog)
from lurker_lab.suites.schema import round_plan
from test_schema import plan


OPERATIONS = {"workspace-check", "workspace-tests", "script-tests", "release-build", "package-install",
              "package-cycle", "cli-smoke", "age-passphrase"}


class PilotCatalogTests(unittest.TestCase):
    def test_physical_mac_pilot_includes_unknown_subcommand_and_wrong_passphrase(self):
        recipes = {item["id"]: item for item in pilot_recipes("macos", "1" * 64)}
        smoke = recipes["S01"]
        self.assertTrue(smoke["key"].endswith("/default"))
        self.assertEqual(smoke["parameters"]["unknown"], "lurker-lab-unrecognized-subcommand")
        self.assertEqual([item["id"] for item in smoke["assertions"][-4:]],
                         ["unknown-completed", "unknown-exit", "unknown-diagnostic", "storage-unchanged"])
        age = recipes["E01"]
        self.assertTrue(age["key"].endswith("/default"))
        self.assertEqual(age["parameters"]["private_diagnostics"], {"age-wrong-decrypt": {"wrong": "Decrypting age file:"}})
        self.assertEqual([item["id"] for item in age["assertions"][-8:-2]],
                         ["wrong-decrypt-terminal-protocol", "wrong-decrypt-completed", "wrong-decrypt-exit",
                          "wrong-diagnostic", "wrong-output-absent", "wrong-private-staging-absent"])
        self.assertEqual(recipes["B04"]["parameters"]["version"], recipes["B05"]["parameters"]["version"])

    def test_all_eleven_native_profiles_expand_the_same_fixed_pilot_ids(self):
        catalog, rows = pilot_catalog(reversed(HOST_IDS), "1" * 64, OPERATIONS)
        value = plan()
        value.update(hosts=sorted(HOST_IDS), plan=rows)
        round_plan(value)
        self.assertEqual(len(rows), 11 * 8)
        self.assertEqual(catalog["kind"], "pilot")
        for host in HOST_IDS:
            self.assertEqual(tuple(row["id"] for row in rows if row["host"] == host), PILOT_IDS)
        for row in rows:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(hashlib.sha256(json_bytes(recipe)).hexdigest(), row["recipe_sha256"])
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertTrue(row["assertions"])

    def test_unimplemented_operation_or_incomplete_qualification_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not implemented"):
            pilot_catalog(["debian"], "1" * 64, OPERATIONS - {"age-passphrase"})
        catalog, rows = qualification_catalog()
        incomplete = [row for row in rows if (row["host"], row["id"]) != ("macos", "R06")]
        self.assertEqual(len(incomplete), len(rows) - 1)
        with patch("lurker_lab.suites.planning.qualification_candidates.qualification_candidates",
                   return_value=(catalog, incomplete)):
            with self.assertRaisesRegex(ValueError, "not complete.*macos/R06"):
                qualification_catalog()
        for hosts in ([], ["debian", "debian"], ["unknown"]):
            with self.subTest(hosts=hosts), self.assertRaises(ValueError):
                pilot_catalog(hosts, "1" * 64, OPERATIONS)

    def test_independent_build_and_final_package_cleanup_are_explicit(self):
        recipes = {recipe["id"]: recipe for recipe in pilot_recipes("debian", "1" * 64)}
        self.assertEqual(recipes["B04"]["requires"], [])
        self.assertEqual(recipes["B06"]["phase"], "finalize")
        self.assertEqual(recipes["B06"]["cleanup"], "restore-initial-installation")
        self.assertNotIn(recipes["S01"]["key"], recipes["B06"]["requires"])
        self.assertEqual(recipes["B05"]["privilege"], "mixed")
        self.assertEqual(recipes["E01"]["parameters"]["input"]["bytes"], 184292)
        self.assertEqual(recipes["E01"]["privilege"], "login-user")

    def test_openbsd_cli_requires_a_complete_native_storage_observation(self):
        recipe = next(recipe for recipe in pilot_recipes('openbsd', '1'*64) if recipe['id'] == 'S01')
        identifiers = [item['id'] for item in recipe['assertions']]
        self.assertEqual(identifiers[:2], ['installed-artifact-match', 'storage-inventory-readable'])
        self.assertEqual(identifiers[-1], 'storage-unchanged')

    def test_expectations_do_not_leak_mutations_to_a_later_plan(self):
        first = pilot_recipes("debian", "1" * 64)
        first[0]["parameters"]["workspace"].append("foreign-member")
        second = pilot_recipes("debian", "1" * 64)
        self.assertEqual(second[0]["parameters"]["workspace"], WORKSPACE)
        self.assertNotIn("foreign-member", WORKSPACE)
        self.assertIn("x86_64-unknown-freebsd", str(pilot_recipes("freebsd", "1" * 64)))
        self.assertIn("aarch64-apple-darwin", str(pilot_recipes("macos", "1" * 64)))

    def test_skip_policy_is_fixed_by_native_scope(self):
        self.assertEqual(len(allowed_skips("debian")), 14)
        self.assertEqual(len(allowed_skips("freebsd")), 12)
        elf_controls = {
            "test_stage_unix.PackagingPolicy.test_real_elf_dependency_audit_executes_metadata_tools_only",
            "test_linux_private_elf.PrivateElfTests.test_real_native_elf_soname_is_read_without_executing_payload",
        }
        self.assertEqual(set(allowed_skips("macos")), set(allowed_skips("netbsd")) | elf_controls)
        self.assertEqual(len(allowed_skips("openbsd")), 12)
        self.assertFalse(any("RetainedNativeInputs" in name for name in allowed_skips("freebsd")))
        self.assertFalse(any("freebsd_lkl" in name for name in allowed_skips("freebsd")))
        self.assertFalse(any("openbsd_lkl" in name for name in allowed_skips("openbsd")))


if __name__ == "__main__":
    unittest.main()
