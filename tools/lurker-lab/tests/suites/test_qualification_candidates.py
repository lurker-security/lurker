"""Check that full-round candidates match their executable native selections."""

import hashlib
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.qualification_candidates import qualification_candidates
from lurker_lab.suites.qualification_requirements import other_qualification_gaps, required_fixed_keys


class QualificationCandidateTests(unittest.TestCase):
    def setUp(self):
        self.registered = {host: supported_operations(host) for host in HOST_IDS}

    def test_round_contains_platform_and_regression_recipes_with_their_dependencies(self):
        catalog, rows = qualification_candidates("1" * 64, self.registered)
        self.assertEqual(catalog["kind"], "qualification")
        keys = [row["key"] for row in rows]
        self.assertEqual(keys, sorted(set(keys)))
        available = set(keys)
        self.assertEqual({row["host"] for row in rows}, set(HOST_IDS))
        counted = {(row["host"], row["id"]) for row in rows}
        for expected in (("dragonflybsd", "Y03"), ("macos", "M05"), ("archlinux", "L06"), ("gentoo", "D06"),
                         ("freebsd", "V03"), ("netbsd", "V09"), ("netbsd", "R01"), ("openbsd", "O05")):
            self.assertIn(expected, counted)
        self.assertIn("debian/V01/luks/ext4/inner/file/mixed/cli/passphrase/aes/default", available)
        self.assertIn("opensuse/V01/luks/xfs/inner/file/mixed/cli/passphrase/aes/default", available)
        for row in rows:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(hashlib.sha256(json_bytes(recipe)).hexdigest(), row["recipe_sha256"])
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertTrue(set(row["requires"]) <= available)

    def test_uncovered_procedures_and_distinct_file_recipes_are_reported(self):
        _, rows = qualification_candidates("1" * 64, self.registered)
        keys = {row["key"] for row in rows}
        for host in HOST_IDS:
            expected_file = {key for key in required_fixed_keys(host) if key.split("/")[1].startswith("E")}
            self.assertEqual(len(expected_file), 16)
            self.assertTrue(expected_file <= keys)
        gaps = "; ".join(other_qualification_gaps(rows))
        self.assertIn("11 full S05 procedures, starting with archlinux/S05", gaps)
        self.assertIn("S06–S07 procedures, starting with dragonflybsd/S06", gaps)
        self.assertIn("R01–R08 procedures, starting with archlinux/R02", gaps)
        self.assertIn("platform procedures, starting with archlinux/L03", gaps)

    def test_a_changed_recipe_for_the_same_key_refuses_the_round(self):
        def conflicting_selection(hosts, lockfile, registered, *, suite):
            catalog, rows = development_catalog(hosts, lockfile, registered, suite=suite)
            if suite == "file":
                row = rows[0]
                recipe = catalog["recipes"][row["recipe_sha256"]] | {"timeout_seconds": 12345}
                stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
                catalog["recipes"][stamp] = recipe
                row["recipe_sha256"] = stamp
            return catalog, rows

        with patch("lurker_lab.suites.qualification_candidates.development_catalog", side_effect=conflicting_selection):
            with self.assertRaisesRegex(ValueError, "selections disagree on the recipe for"):
                qualification_candidates("1" * 64, self.registered)
