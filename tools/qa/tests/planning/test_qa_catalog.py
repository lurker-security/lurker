import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import qualification_catalog
from lurker_lab.suites.planning.permissions import required_permissions
from lurker_lab.suites.planning.qa_catalog import assigned_catalog, qa_catalog


class PermissionSelection(unittest.TestCase):
    def test_only_assigned_hosts_include_reboots(self):
        enabled = {"debian", "freebsd"}
        hosts = {name: dict(allow_reboot=name in enabled, allow_hardware_stress_tests=name not in enabled)
                 for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        reboots = [row for row in rows if row["id"] in {"V10", "F06", "N06", "Y07"}]
        self.assertEqual({row["host"] for row in reboots}, enabled)
        self.assertEqual(len(reboots), 13)
        self.assertEqual({row["host"] for row in rows if row["id"] == "V04"}, set(HOST_IDS))
        self.assertTrue(all(list(required_permissions(catalog["recipes"][row["recipe_sha256"]])) == ["allow_reboot"] for row in reboots))

    def test_no_assigned_disks_preserves_image_tests_and_ordinary_reboots(self):
        hosts = {name: dict(allow_reboot=name != "macos", allow_hardware_stress_tests=name != "macos",
                            allow_physical_device_tests=False, devices=[]) for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        # The complete historical inventory remains visible. Seven of the
        # original 32 disk-only cases also require experimental drivers.
        self.assertEqual(len(rows), 2114 - 282 - 25)
        self.assertEqual(sum(row["id"] == "L02" for row in rows), 234)
        self.assertEqual(sum(row["id"] == "L08" for row in rows), 30)
        self.assertEqual(sum("allow_reboot" in required_permissions(r) for r in catalog["recipes"].values()), 56)
        self.assertEqual({row["host"] for row in rows if row["id"] == "V01"}, set(HOST_IDS))
        partitions = [r for r in catalog["recipes"].values()
                      if r["host"].endswith("bsd") and r["fixture"].startswith("assigned-")]
        freebsd = [r for r in partitions if r["host"] == "freebsd"]
        self.assertEqual(sorted(r["id"] for r in freebsd), ["F02"] * 4 + ["V01"] * 16)
        from lurker_lab.suites.freebsd.freebsd_guardian_storage import freebsd_guardian_storage_recipe
        for recipe in freebsd:
            self.assertIn(recipe["key"].replace("/device/", "/file/"), recipe["requires"])
            if recipe["id"] == "V01":
                params = recipe["parameters"]
                self.assertEqual(recipe, freebsd_guardian_storage_recipe(params["backend"], params["filesystem"], "device"))
        other = [r for r in partitions if r["host"] != "freebsd"]
        self.assertEqual(sorted((r["host"], r["id"]) for r in other),
                         [("dragonflybsd", "V02")] * 3 + [("dragonflybsd", "Y07")])
        for recipe in partitions:
            self.assertIs(recipe["parameters"]["native_virtual_disk"], True)
        dragonfly = hosts["dragonflybsd"]
        with self.assertRaisesRegex(ValueError, "allow_reboot"):
            assigned_catalog({"dragonflybsd": dragonfly | {"allow_reboot": False}}, {"cases": ["Y07"]})
        with self.assertRaisesRegex(ValueError, "assigned disposable disk"):
            assigned_catalog({"dragonflybsd": dragonfly}, {"cases": ["dragonflybsd/Y02/veracrypt/hammer2/inner/device/mixed/cli/passphrase/aes/default"]})
        for name in hosts:
            if name.endswith("bsd"):
                hosts[name]["devices"] = [{"kind": "guest-disk"}]
        self.assertEqual(len(assigned_catalog(hosts, {})[1]), 2114 - 282)

    def test_stable_selection_keeps_refusals_and_rejects_explicit_inactive_drivers(self):
        hosts = {name: dict(allow_reboot=name != "macos", devices=[{"kind": "guest-disk"}])
                 for name in HOST_IDS}
        inactive = {
            "netbsd": {"ext4"}, "openbsd": {"apfs", "xfs"}, "freebsd": {"apfs", "hammer2"},
            "macos": {"ext4", "ufs2"}, "dragonflybsd": {"ext4", "ntfs", "exfat"},
        }
        _, rows = assigned_catalog(hosts, {})
        for row in rows:
            host, identifier, _, fs, *_ = row["key"].split("/")
            if identifier != "L08":
                self.assertNotIn(fs, inactive.get(host, {"apfs", "hammer2", "ufs1", "ufs2"}))
        with self.assertRaisesRegex(ValueError, "experimental path inactive"):
            assigned_catalog({"debian": hosts["debian"]}, {"cases": ["L05"]})

    def test_all_forty_mac_refusals_and_recovery_routes_use_installed_fixtures(self):
        from collections import Counter
        catalog, rows = qa_catalog(hosts={"macos"}, reboot_hosts=set())
        _, current = assigned_catalog({"macos": {"devices": []}}, {})
        selected = {r["key"] for r in current}
        negative = {"R07": "credential-refusals", "R08": "changed-keyfile",
                    "M02": "apple-refusal", "M04": "cross-parent-refusal"}
        expected = {"E10": 3, "E11": 2, "R03": 3, "R07": 1, "R08": 1, "S07": 1,
                    "M02": 2, "M04": 1, "M06": 1, "V04": 6, "V05": 6, "V06": 6, "V07": 6, "V08": 1}
        seen = Counter()
        for row in rows:
            self.assertNotIn("negative-policy-blocked", row["key"])
            case = row["id"]
            if case not in expected or (case in negative and row["key"].split("/")[-1] != negative[case]):
                continue
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(recipe["artifact_kind"], "installed", row["key"])
            self.assertEqual(list(required_permissions(recipe)), [], row["key"])
            self.assertNotIn("negative_policy", recipe["parameters"])
            self.assertIs(recipe["parameters"].get("negative_tests_permitted", True), True)
            self.assertIn("installed-artifact-match", row["assertions"])
            # M04 requires a live experimental UFS2 mount before the rename.
            self.assertEqual(row["key"] in selected, case != "M04")
            seen[case] += 1
        self.assertEqual(seen, expected)
        self.assertEqual(sum(seen.values()), 40)

    def test_private_virtual_disk_exempts_only_the_external_disk_requirement(self):
        from lurker_lab.suites.planning.permissions import missing_permission
        recipe = {"operation": "dragonfly-combined-reboot", "host": "dragonflybsd",
                  "fixture": "assigned-gpt-partition", "parameters": {"native_virtual_disk": True}}
        host = {"devices": [], "allow_physical_device_tests": False}
        self.assertEqual(missing_permission(recipe, host), "allow_reboot = true")
        host["allow_reboot"] = True
        self.assertIsNone(missing_permission(recipe, host))
        self.assertEqual(missing_permission(recipe | {"parameters": {}}, host), "an assigned disposable disk")
        self.assertEqual(missing_permission(recipe | {"fixture": "physical-sample"}, host),
                         "allow_physical_device_tests = true")

    def test_physical_sample_requires_opt_in_and_adapter_support(self):
        from lurker_lab.suites.planning.permissions import has_assigned_disk
        media = {"devices": [{"kind": "physical-sample"}]}
        self.assertFalse(has_assigned_disk("freebsd", media))
        media["allow_physical_device_tests"] = True
        self.assertEqual({name for name in HOST_IDS if has_assigned_disk(name, media)}, {"freebsd", "netbsd"})

    def test_future_stress_case_requires_opt_in(self):
        recipe = {"operation": "stress", "fixture": "none", "parameters": {"hardware_stress": True}}
        self.assertEqual(list(required_permissions(recipe)), ["allow_hardware_stress_tests"])
        self.assertEqual(list(required_permissions(dict(recipe, fixture="physical-sample"))),
                         ["allow_hardware_stress_tests", "allow_physical_device_tests"])

    def test_normal_reboot_and_storage_faults_do_not_authorize_power_loss(self):
        hosts = {"debian": {"allow_reboot": True}}
        for name in ("full-storage", "io-error"):
            _, rows = assigned_catalog(hosts, {"campaign": name})
            self.assertTrue(rows)
        with self.assertRaisesRegex(ValueError, "allow_hardware_stress_tests"):
            assigned_catalog(hosts, {"campaign": "power-loss"})
        _, rows = assigned_catalog({"debian": {"allow_hardware_stress_tests": True}}, {"campaign": "power-loss"})
        self.assertIn("C06", {row["id"] for row in rows})

    def test_explicit_disabled_case_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "allow_reboot"):
            assigned_catalog({"debian": {"allow_hardware_stress_tests": True}}, {"cases": ["V10"]})



class PackageOnlyCatalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = qualification_catalog(reboot_hosts=set())

    def setUp(self):
        self.enterContext(patch("lurker_lab.suites.planning.qa_catalog.qualification_catalog", return_value=self.original))

    def test_full_inventory_keeps_exercise_and_lifecycle(self):
        catalog, rows = qa_catalog(reboot_hosts=set())
        by_key = {row["key"]: row for row in rows}
        expected = {row["key"]: row for row in self.original[1]
                    if row["id"] not in ("B01", "B02", "B03", "B04", "R05", "Y03")}
        omitted = expected.keys() - by_key.keys()
        self.assertEqual(len(omitted), 19)
        for key in omitted:
            alias = expected[key]
            self.assertIn(alias["id"], {"L05", "Y01"})
            primary = key.replace("/L05/", "/V02/").replace("/Y01/", "/S03/").replace("/inner/", "/container/")
            original = self.original[0]["recipes"][alias["recipe_sha256"]]
            retained = catalog["recipes"][by_key[primary]["recipe_sha256"]]
            self.assertEqual(original, retained | {k: original[k] for k in ("key", "id", "suite")})
        self.assertEqual(set(by_key), expected.keys() - omitted)
        self.assertEqual(len(by_key), 2114)
        for identifier in ("B05", "B06"):
            self.assertEqual({row["host"] for row in rows if row["id"] == identifier}, set(HOST_IDS))
        for row in rows:
            original = expected[row["key"]]
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertNotIn("lockfile_sha256", recipe["parameters"])
            self.assertNotIn(recipe["artifact_kind"], {"staged", "source", "test"})
            if row["id"] == "B05":
                self.assertEqual(row["requires"], [])
                self.assertEqual(row["assertions"], ["initial-installation-restorable", "candidate-install-exit",
                                                      "installed-bytes-match", "installed-admin-owned"])
            else:
                self.assertEqual(row["assertions"], original["assertions"])
                self.assertTrue(set(original["requires"]).issubset(row["requires"]))

    def test_single_alias_remains_selectable_and_changed_checks_are_never_merged(self):
        from lurker_lab.suites.planning.qa_catalog import redundant_keys
        key = next(r["key"] for r in self.original[1] if r["key"].startswith("debian/L05/cryfs/"))
        primary = key.replace("/L05/", "/V02/")
        catalog, rows = qa_catalog(hosts=["debian"], reboot_hosts=set(), cases=[key])
        self.assertIn(key, {r["key"] for r in rows})
        records = {r["key"]: (r, self.original[0]["recipes"][r["recipe_sha256"]])
                   for r in self.original[1] if r["key"] in {key, primary}}
        self.assertEqual(list(redundant_keys(records, set(records))), [key])
        row, recipe = records[key]
        records[key] = row, recipe | {"assertions": recipe["assertions"][:-1]}
        self.assertEqual(list(redundant_keys(records, set(records))), [])

    def test_filtered_pilots_always_finalize_installs(self):
        from lurker_lab.suites.planning.execution_order import execution_order

        for selection in (["S01", "E01"], ["B05"], ["B06"]):
            catalog, rows = qa_catalog(reboot_hosts=set(), cases=selection)
            for host in HOST_IDS:
                ordered = execution_order([row for row in rows if row["host"] == host], catalog["recipes"])
                self.assertEqual([row["id"] for row in ordered], ["B05", *sorted(set(selection) - {"B05", "B06"}), "B06"])

    def test_mac_partition_adapter_and_planner_bind_the_same_file_prerequisite(self):
        from lurker_lab.suites.macos.macos_partition_storage import macos_partition_storage_recipe
        for backend in ("apfs", "veracrypt"):
            expected = macos_partition_storage_recipe(backend)
            catalog, rows = qa_catalog(hosts=["macos"], cases=[expected["key"]], reboot_hosts=set())
            row = next(row for row in rows if row["key"] == expected["key"])
            self.assertEqual(catalog["recipes"][row["recipe_sha256"]], expected)
            paired = row["key"].replace("/device/mixed/", "/file/login-user/")
            self.assertIn(paired, row["requires"])
            self.assertIn(paired, {item["key"] for item in rows})

    def test_device_selection_keeps_file_dependency(self):
        for host in ("openbsd", "netbsd"):
            key = next(row["key"] for row in self.original[1]
                       if row["host"] == host and row["id"] == "V01" and "/device/" in row["key"])
            _, rows = qa_catalog(hosts=[host], cases=[key, key], reboot_hosts=set())
            paired = key.replace("/device/", "/file/")
            selected = {row["key"]: row for row in rows}
            self.assertIn(paired, selected[key]["requires"])
            self.assertIn(paired, selected)
            self.assertIn("B05", {row["id"] for row in rows})
            self.assertEqual(len(rows), len(selected))

    def test_named_bsd_device_pilots_resolve_only_the_requested_file_pair(self):
        for host, suite in (("netbsd", "netbsd"), ("netbsd", "netbsd-wedge"),
                            ("openbsd", "openbsd-device-storage")):
            with self.subTest(suite=suite):
                selection = {"suites": [suite]}
                assigned = {host: {"devices": [{"kind": "guest-disk"}]}}
                _, rows = assigned_catalog(assigned, selection)
                device = next(row for row in rows if row["id"] == "V01" and "/device/" in row["key"])
                pair = device["key"].replace("/device/", "/file/")
                self.assertIn(pair, device["requires"])
                _, chosen = assigned_catalog(assigned, selection | {"cases": [device["key"]]})
                self.assertEqual({r["key"] for r in chosen if r["id"] == "V01"}, {device["key"], pair})
                self.assertEqual({r["id"] for r in chosen}, {"B05", "V01", "B06"})
                with self.assertRaisesRegex(ValueError, "assigned disposable disk"):
                    assigned_catalog({host: {"devices": []}}, selection | {"cases": [device["key"]]})

    def test_source_checks_are_never_selectable(self):
        for identifier in ("B01", "B02", "B03", "B04", "R05", "Y03"):
            with self.assertRaisesRegex(ValueError, "unavailable QA"):
                qa_catalog(reboot_hosts=set(), cases=[identifier])

    def test_named_package_pilots_preserve_exercises_and_filter_build_steps(self):
        for selection in (["smoke"], ["file", "storage"], ["policy"], ["frontend"], ["implemented"]):
            with self.subTest(selection=selection):
                catalog, rows = qa_catalog(hosts=["debian"], suites=selection, reboot_hosts=set())
                self.assertEqual({row["host"] for row in rows}, {"debian"})
                self.assertEqual(len({row["key"] for row in rows}), len(rows))
                self.assertTrue({"B05", "B06", "E01", "S01"} <= {row["id"] for row in rows})
                self.assertTrue(all(recipe["phase"] not in {"source", "build"}
                                    for recipe in catalog["recipes"].values()))
        with self.assertRaisesRegex(ValueError, "unavailable QA"):
            qa_catalog(hosts=["debian"], suites=["file"], cases=["B04"], reboot_hosts=set())
