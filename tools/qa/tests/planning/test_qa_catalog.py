import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import LINUX, qualification_catalog
from lurker_lab.suites.planning.permissions import required_permissions
from lurker_lab.suites.planning.qa_catalog import assigned_catalog, qa_catalog


class PermissionSelection(unittest.TestCase):
    def test_disabled_modules_stay_out_of_live_plans_and_worker_dispatch(self):
        from lurker_lab.suites.planning.product_scope import MODULES, require_product_scope

        self.assertEqual(MODULES, dict(desktop=False, physical_disk=False, experimental_filesystems=False))
        hosts = {name: {"allow_reboot": True} for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        self.assertEqual(rows, assigned_catalog(hosts, {"suites": ["cli"]})[1])
        self.assertEqual({r["key"].split("/")[7] for r in rows}, {"cli", "none"})
        for r in catalog["recipes"].values():
            require_product_scope(r, dispatch=True)
        for suite in ("smoke", "frontend", "regression"):
            _, pilot = assigned_catalog({"debian": {}}, {"suites": [suite]})
            self.assertEqual({r["key"].split("/")[7] for r in pilot}, {"cli", "none"})

    def test_desktop_recipes_remain_readable_but_cannot_run(self):
        from lurker_lab.suites.planning.product_scope import require_product_scope

        hosts = {"debian": {}}
        catalog, rows = assigned_catalog(hosts, {"suites": ["desktop"]}, dispatch=False)
        for suite in ("desktop", "desktop-ui", "desktop-helper", "desktop-features", "linux-wayland"):
            with self.assertRaisesRegex(ValueError, "disabled"):
                assigned_catalog(hosts, {"suites": ["cli", suite]})
        for frontend in ("desktop", "cli-desktop-cli", "helper"):
            row = next(row for row in rows if row["key"].split("/")[7] == frontend)
            with self.assertRaisesRegex(ValueError, "disabled"):
                require_product_scope(catalog["recipes"][row["recipe_sha256"]], dispatch=True)
            for selection in (row["key"], row["id"]):
                with self.assertRaisesRegex(ValueError, "disabled"):
                    assigned_catalog(hosts, {"cases": ["A01", selection]})

    def test_package_qa_never_constructs_source_or_build_cases(self):
        with patch("lurker_lab.suites.planning.catalog.archive_definitions", side_effect=AssertionError):
            for suites in (["smoke"], ["file"], ["all"]):
                catalog, rows = qa_catalog(reboot_hosts=set(), hosts=["debian"], suites=suites)
                self.assertFalse({"B01", "B02", "B03", "B04"} & {r["id"] for r in rows})
                self.assertFalse({"package-install", "package-cycle"} &
                                 {r["operation"] for r in catalog["recipes"].values()})

    def test_only_the_selected_add_action_changes_in_a_pilot(self):
        hosts = {name: {} for name in ("gentoo", "debian")}
        selection = {"cases": ["A02", "E04"], "suites": ["all"]}
        rule = dict(case="A02", variant="gnupg-add", exclude=["gentoo"], reason="Option unavailable.")
        _, original = assigned_catalog(hosts, selection)
        catalog, updated = assigned_catalog(hosts, selection, rule)
        self.assertEqual([r["key"] for r in original], [r["key"] for r in updated])
        changes = [b for a, b in zip(original, updated) if a != b]
        self.assertEqual(len(changes), 1)
        recipe = catalog["recipes"][changes[0]["recipe_sha256"]]
        self.assertEqual((recipe["host"], recipe["id"], recipe["parameters"]["variant"]),
                         ("gentoo", "A02", "gnupg-add"))
        with self.assertRaises(ValueError):
            assigned_catalog(hosts, selection, rule | {"case": "E04"})

    def test_site_exclusions_match_exact_key_fields_and_reject_mistakes(self):
        from lurker_lab.suites.planning.exclusions import exclusions_by_case, match_exclusion

        rule = dict(hosts=["archlinux"], cases=["V01"], filesystem="zfs", reason="Driver unavailable.")
        key = "archlinux/V01/luks/zfs/inner/file/mixed/cli/passphrase/aes/default"
        for wrong in ({"hosts": ["other"]}, {"cases": ["B05"]}, {"cases": ["V01", "V01"]},
                      {"hosts": []}, {"filesystem": "*"}, {"reason": " "}, {"typo": "zfs"}):
            with self.subTest(change=wrong), self.assertRaises(ValueError):
                exclusions_by_case([rule | wrong])
        index = exclusions_by_case([rule])
        self.assertEqual(match_exclusion(key, index), (0, rule["reason"]))
        for changed in (key.replace("/zfs/", "/xfs/"), key.replace("archlinux", "ubuntu"), key.replace("V01", "V09")):
            self.assertIsNone(match_exclusion(changed, index))
        with self.assertRaisesRegex(ValueError, "overlapping"):
            match_exclusion(key, exclusions_by_case([rule, rule]))
        with self.assertRaisesRegex(ValueError, "No applicable case"):
            assigned_catalog({"archlinux": {}}, {}, [rule | {"filesystem": "typo"}])

    def test_only_assigned_hosts_include_reboots(self):
        enabled = {"debian", "freebsd"}
        hosts = {name: dict(allow_reboot=name in enabled, allow_hardware_stress_tests=name not in enabled)
                 for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        reboots = [row for row in rows if row["id"] in {"V10", "F06", "N06"}]
        self.assertEqual({row["host"] for row in reboots}, enabled)
        self.assertEqual(len(reboots), 13)
        self.assertEqual({row["host"] for row in rows if row["id"] == "V04"}, set(HOST_IDS))
        self.assertTrue(all(list(required_permissions(catalog["recipes"][row["recipe_sha256"]])) == ["allow_reboot"] for row in reboots))

    def test_disk_permissions_do_not_enable_disabled_procedures(self):
        hosts = {name: dict(allow_reboot=name != "macos", allow_physical_device_tests=False, devices=[])
                 for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        from collections import Counter
        reboots = Counter(r["host"] for r in catalog["recipes"].values()
                          if "allow_reboot" in required_permissions(r))
        self.assertEqual(reboots, {**dict.fromkeys(LINUX, 6), "freebsd": 7, "netbsd": 3,
                                   "openbsd": 3, "dragonflybsd": 2})
        self.assertEqual({row["host"] for row in rows if row["id"] == "V01"}, set(HOST_IDS))
        for host in hosts.values():
            host.update(allow_physical_device_tests=True, devices=[{"kind": "guest-disk"}, {"kind": "physical-sample"}])
        self.assertEqual((catalog, rows), assigned_catalog(hosts, {}))
        self.assertFalse(any(r["fixture"].startswith("assigned-") for r in catalog["recipes"].values()))
        self.assertFalse(any(r["key"].split("/")[5] in {"device", "device-backed-dir", "physical-sample"}
                             for r in rows))

    def test_mac_refusals_and_recovery_use_stable_installed_fixtures(self):
        from collections import Counter
        # Check the complete definitions, including the inactive S07 recipe.
        catalog, rows = assigned_catalog({"macos": {"devices": []}}, {}, dispatch=False)
        negative = {"R07": "credential-refusals", "R08": "changed-keyfile",
                    "M02": "apple-refusal"}
        expected = {"E10": 3, "E11": 2, "R03": 3, "R07": 1, "R08": 1, "S07": 1,
                    "M02": 2, "V04": 5, "V05": 5, "V06": 5, "V07": 5, "V08": 1}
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
            seen[case] += 1
        self.assertEqual(seen, expected)
        for identifier in ("V04", "V05", "V06", "V07"):
            self.assertEqual({r["key"].split("/")[2] for r in rows if r["id"] == identifier},
                             {"apple", "veracrypt", "cryfs", "gocryptfs", "cryptomator"})

    def test_private_virtual_disk_exempts_only_the_external_disk_requirement(self):
        from lurker_lab.suites.planning.permissions import missing_permission
        recipe = {"operation": "freebsd-guardian-device", "host": "freebsd",
                  "fixture": "assigned-gpt-partition", "parameters": {"native_virtual_disk": True}}
        host = {"devices": [], "allow_physical_device_tests": False}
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

    def test_package_signatures_are_outside_product_qa(self):
        from lurker_lab.suites.campaigns.campaign_catalog import CAMPAIGNS

        self.assertNotIn("signatures", CAMPAIGNS)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            assigned_catalog({"openbsd": {}}, {"campaign": "signatures"})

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
        expected = {row["key"]: row for row in self.original[1]}
        self.assertEqual(len(by_key), len(rows))
        self.assertTrue({"E01", "E11", "V01", "V02", "V03", "S03", "S05", "S06", "S07", "R06"}
                        <= {row["id"] for row in rows})
        for identifier in ("B05", "B06"):
            self.assertEqual({row["host"] for row in rows if row["id"] == identifier}, set(HOST_IDS))
        for row in rows:
            original = expected.get(row["key"], row)
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertNotIn("lockfile_sha256", recipe["parameters"])
            self.assertNotIn(recipe["artifact_kind"], {"staged", "source", "test"})
            if row["id"] == "B05":
                self.assertEqual(row["requires"], [])
                self.assertEqual(row["assertions"], ["initial-installation-restorable", "candidate-ready",
                                                      "installed-bytes-match", "installed-admin-owned"])
                self.assertEqual(recipe["operation"], "admit-product")
            elif row["id"] == "B06":
                self.assertEqual(recipe["operation"], "restore-product")
                self.assertEqual(row["assertions"], ["all-live-resources-closed", "initial-installation-restored"])
            else:
                self.assertEqual(row["assertions"], original["assertions"])
                self.assertTrue(set(original["requires"]).issubset(row["requires"]))

    def test_stable_storage_and_directory_methods(self):
        _, rows = qa_catalog(reboot_hosts=set())
        routes = {tuple(r["key"].split("/")[i] for i in (0, 1, 2, 3)) for r in rows}
        for host, identifier, backend, filesystem in routes:
            if host in {"archlinux", "debian", "fedora", "gentoo", "opensuse", "ubuntu"}:
                self.assertNotIn(filesystem, {"ufs1", "ufs2", "apfs", "hammer2"})
            if host == "dragonflybsd":
                self.assertNotIn(backend, {"cryptomator", "cryfs", "gocryptfs"})
                self.assertNotIn(filesystem, {"ext4", "ntfs", "exfat"})
            if host == "freebsd":
                self.assertNotIn(filesystem, {"hammer2", "apfs"})
            if host == "netbsd":
                self.assertNotEqual(filesystem, "ext4")
            if host == "openbsd":
                self.assertNotIn(filesystem, {"apfs", "xfs"})
            if host == "macos":
                self.assertNotIn(filesystem, {"ext4", "ufs2"})
        self.assertEqual({r for r in routes if r[1] == "V03"}, {("openbsd", "V03", "veracrypt", "ext4")})
        self.assertIn(("netbsd", "V01", "cgd", "hammer2"), routes)
        self.assertIn(("macos", "V01", "apple", "apfs"), routes)
        self.assertIn(("freebsd", "V01", "geli", "ext4"), routes)
        self.assertIn(("freebsd", "V09", "pefs", "ufs2"), routes)
        self.assertIn(("freebsd", "V02", "cryfs", "ntfs"), routes)

    def test_filtered_pilots_always_finalize_installs(self):
        from lurker_lab.suites.planning.execution_order import execution_order

        for identifier in ("B05", "B06"):
            with self.assertRaisesRegex(ValueError, "automatic"):
                assigned_catalog({"debian": {}}, {"cases": [identifier]})
        for selection in (["S01", "E01"], ["B05"], ["B06"]):
            catalog, rows = qa_catalog(reboot_hosts=set(), cases=selection)
            for host in HOST_IDS:
                ordered = execution_order([row for row in rows if row["host"] == host], catalog["recipes"])
                self.assertEqual([row["id"] for row in ordered], ["B05", *sorted(set(selection) - {"B05", "B06"}), "B06"])

    def test_disallowed_cases_cannot_be_selected_by_alias_or_full_key(self):
        from lurker_lab.suites.planning.product_scope import DISABLED_SUITES, require_product_scope

        for suite in DISABLED_SUITES:
            with self.subTest(suite=suite), self.assertRaisesRegex(ValueError, "unavailable QA suite"):
                qa_catalog(hosts=["debian"], suites=[suite], reboot_hosts=set())
        for identifier in ("M04", "M06", "L04", "L05", "L08", "Y01", "Y07", "Y05", "D06", "N02"):
            with self.subTest(identifier=identifier), self.assertRaisesRegex(ValueError, "unavailable QA"):
                qa_catalog(reboot_hosts=set(), cases=[identifier])
        for host, token in (("macos", "/device/"), ("openbsd", "/device/"), ("netbsd", "/device/"),
                            ("freebsd", "/device/"),
                            ("debian", "/ufs1/"), ("macos", "/ext4/"), ("freebsd", "/hammer2/")):
            item = next(r for r in self.original[0]["recipes"].values() if r["host"] == host and token in r["key"])
            with self.subTest(key=item["key"]), self.assertRaisesRegex(ValueError, "disabled"):
                require_product_scope(item)
            with self.assertRaisesRegex(ValueError, "unavailable QA"):
                qa_catalog(reboot_hosts=set(), hosts=[host], cases=[item["key"]], historical=True)

    def test_source_checks_are_never_selectable(self):
        for identifier in ("B01", "B02", "B03", "B04", "R05", "Y03"):
            with self.assertRaisesRegex(ValueError, "unavailable QA"):
                qa_catalog(reboot_hosts=set(), cases=[identifier])

    def test_named_package_pilots_preserve_exercises_and_filter_build_steps(self):
        for selection in (["smoke"], ["file", "storage"], ["frontend"], ["implemented"]):
            with self.subTest(selection=selection):
                catalog, rows = qa_catalog(hosts=["debian"], suites=selection, reboot_hosts=set())
                self.assertEqual({row["host"] for row in rows}, {"debian"})
                self.assertEqual(len({row["key"] for row in rows}), len(rows))
                self.assertTrue({"B05", "B06", "E01", "S01"} <= {row["id"] for row in rows})
                self.assertTrue(all(recipe["phase"] not in {"source", "build"}
                                    for recipe in catalog["recipes"].values()))
        with self.assertRaisesRegex(ValueError, "unavailable QA"):
            qa_catalog(hosts=["debian"], suites=["file"], cases=["B04"], reboot_hosts=set())

    def test_all_actions_have_one_case_per_host_and_groups_partition_product_cases(self):
        from lurker_lab.suites.planning.catalog import CLI_ACTIONS
        from lurker_lab.suites.planning.groups import GROUPS, OPERATIONS, case_group

        catalog, rows = qa_catalog(reboot_hosts=set())
        self.assertEqual({case_group(row["key"]) for row in rows}, set(GROUPS) | {"operations"})
        for host in HOST_IDS:
            actions = [catalog["recipes"][r["recipe_sha256"]]["parameters"]["action"] for r in rows
                       if r["host"] == host and r["id"] == "A01"]
            self.assertCountEqual(actions, CLI_ACTIONS)
        for suite, expected in (("cli-vault", {"S03", "V01"}), ("cli-options", {"A01", "S01"}),
                                ("desktop", {"S05", "S06", "S07", "R06"})):
            _, pilot = qa_catalog(hosts=["debian"], suites=[suite], reboot_hosts=set())
            self.assertTrue((expected | OPERATIONS) <= {row["id"] for row in pilot})
            self.assertTrue(all(row["id"] in OPERATIONS or case_group(row["key"]).startswith(suite) for row in pilot))
        with self.assertRaisesRegex(ValueError, "unavailable QA"):
            qa_catalog(hosts=["debian"], suites=["desktop"], cases=["A01"], reboot_hosts=set())

    def test_missing_encryption_routes_stop_the_planner(self):
        from lurker_lab.suites.planning.product_scope import verify_coverage

        _, rows = qa_catalog(reboot_hosts=set())
        keys = [r["key"] for r in rows]
        self.assertNotIn("N04", {r["id"] for r in rows})
        for route in ("debian/V01/luks1/fat32", "ubuntu/V01/luks/ext4/inner/file/login-user",
                      "netbsd/V01/cgd/hammer2", "freebsd/V02/pefs", "openbsd/V03/veracrypt/ext4"):
            with self.subTest(route=route), self.assertRaisesRegex(ValueError, "coverage"):
                verify_coverage([key for key in keys if not key.startswith(route)], HOST_IDS)

    def test_functional_cli_variants_request_their_own_tools(self):
        from lurker_lab.suites.worker import required_capabilities, required_tools

        catalog, rows = qa_catalog(reboot_hosts=set(), cases=["A02"])
        for host in HOST_IDS:
            actions = [catalog["recipes"][r["recipe_sha256"]] for r in rows
                       if r["host"] == host and r["id"] == "A02"]
            self.assertEqual(len(actions), 11)
            for action in actions:
                backend = action["parameters"]["backend"]
                expected = {"openssl": {"openssl"}, "gnupg": {"gpg"}}.get(backend, set())
                self.assertEqual(required_tools(action), {"python"} | expected)
                self.assertEqual(required_capabilities(action), {"file.cms-shared"} if backend == "openssl" else set())
