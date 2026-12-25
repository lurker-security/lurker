import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.planning.capacity import GIB, MIB, RESERVE, allocated_target, allocation_capacity, case_capacity, checkout_capacity
from lurker_lab.suites.macos.macos_veracrypt_storage import FILESYSTEMS, macos_veracrypt_storage_recipe


def observed(path, free=16 * GIB, device=1):
    return {"path": str(path), "measured_at": str(path), "filesystem_device": device,
            "total_bytes": 64 * GIB, "used_bytes": 64 * GIB - free, "free_bytes": free}


class StageCapacityTests(unittest.TestCase):
    def test_shared_paths_add_allocations_and_reserve_only_once(self):
        with patch("lurker_lab.common.capacity.volume", side_effect=observed):
            result = allocation_capacity({"work": ("/work", GIB), "reports": ("/reports", GIB)})
        self.assertTrue(result["ready"])
        self.assertEqual(result["filesystems"]["1"]["required_bytes"], 2 * GIB + RESERVE)

    def test_each_filesystem_keeps_its_own_reserve(self):
        with patch("lurker_lab.common.capacity.volume", side_effect=[
                observed("/work", 2 * GIB), observed("/reports", RESERVE, 2)]):
            result = allocation_capacity({"work": ("/work", GIB), "reports": ("/reports", 1)})
        self.assertFalse(result["ready"])
        self.assertTrue(result["filesystems"]["1"]["ready"])
        self.assertFalse(result["filesystems"]["2"]["ready"])

    def test_unavailable_path_does_not_claim_capacity(self):
        with patch("lurker_lab.common.capacity.volume", side_effect=OSError("unavailable")):
            result = allocation_capacity({"work": ("/work", GIB)})
        self.assertFalse(result["ready"])
        self.assertEqual(result["paths"]["work"]["error"], "capacity-unavailable")

    def test_negative_additional_allocations_are_a_script_error(self):
        with self.assertRaises(ValueError):
            allocation_capacity({"work": ("/work", -1)})


class AllocatedTargetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "cargo-target"

    def test_absent_target_has_no_existing_credit(self):
        self.assertEqual(allocated_target(self.target), 0)

    def test_count_allocated_blocks_once_for_hardlinks_and_skip_external_symlinks(self):
        self.target.mkdir(mode=0o700)
        payload = self.target / "payload"
        payload.write_bytes(b"x" * 8192)
        os.link(payload, self.target / "alias")
        external = self.root / "external"
        external.mkdir()
        (external / "unrelated").write_bytes(b"x" * 65536)
        (self.target / "external").symlink_to(external, target_is_directory=True)
        self.assertEqual(allocated_target(self.target), payload.stat().st_blocks * 512)

    def test_nested_directory_blocks_are_included(self):
        self.target.mkdir(mode=0o700)
        nested = self.target / "debug"
        nested.mkdir()
        payload = nested / "output"
        payload.write_bytes(b"x" * 8192)
        self.assertEqual(allocated_target(self.target), (nested.stat().st_blocks + payload.stat().st_blocks) * 512)

    def test_root_symlink_and_writable_target_cannot_supply_credit(self):
        self.target.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            allocated_target(self.target)
        self.target.unlink()
        self.target.mkdir()
        self.target.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "ownership"):
            allocated_target(self.target)


class CaseCapacityTests(unittest.TestCase):
    roots = {name: "/lab/" + name for name in ("source_root", "work_root", "cache_root", "result_root")}
    environment = {"HOME": "/home/test", "TMPDIR": "/lab/job/temporary", "CARGO_HOME": "/cargo-cache"}

    def measure(self, operation, phase="source", free=16 * GIB, target=0, host="debian"):
        with patch("lurker_lab.common.capacity.volume", side_effect=lambda path: observed(path, free)), \
             patch("lurker_lab.suites.planning.capacity.allocated_target", return_value=target):
            return case_capacity(self.roots, "/lab/job", self.environment, host, {"operation": operation, "phase": phase})

    def test_checkout_requires_only_source_and_report_space(self):
        with patch("lurker_lab.common.capacity.volume", side_effect=lambda path: observed(path, 2 * GIB)):
            result = checkout_capacity(self.roots)
        self.assertTrue(result["ready"])
        self.assertEqual(set(result["paths"]), {"source", "reports"})

    def test_low_build_space_does_not_block_independent_python_tests(self):
        self.assertFalse(self.measure("workspace-tests", free=2 * GIB)["ready"])
        self.assertTrue(self.measure("script-tests", free=2 * GIB)["ready"])

    def test_btrfs_profile_reserves_its_full_fixture_extent(self):
        recipe = {"operation": "freebsd-geli-profile", "phase": "exercise", "parameters": {"filesystem": "btrfs"}}
        with patch("lurker_lab.common.capacity.volume", side_effect=lambda path: observed(path, 3 * GIB)):
            result = case_capacity(self.roots, "/lab/job", self.environment, "freebsd", recipe)
        self.assertFalse(result["ready"])
        self.assertEqual(result["paths"]["encrypted-fixture"]["additional_bytes"], 4 * GIB)

    def test_bsd_veracrypt_cases_reserve_space_before_creating_their_full_images(self):
        for operation in ('bsd-veracrypt-keyfile', 'bsd-veracrypt-refusal', 'bsd-veracrypt-profile'):
            with self.subTest(operation=operation):
                result = self.measure(operation, phase='exercise', free=GIB, host='dragonflybsd')
                self.assertFalse(result['ready'])
                self.assertEqual(result['paths']['work']['additional_bytes'], GIB)

    def test_existing_target_is_credited_against_total_source_phase_budget(self):
        result = self.measure("workspace-tests", free=3 * GIB, target=7 * GIB)
        self.assertTrue(result["ready"])
        self.assertEqual(result["paths"]["cargo-target"]["additional_bytes"], GIB)
        self.assertEqual(result["paths"]["cargo-cache"]["path"], "/cargo-cache")

    def test_target_larger_than_the_estimate_never_creates_negative_demand(self):
        result = self.measure("workspace-tests", target=9 * GIB)
        self.assertEqual(result["paths"]["cargo-target"]["additional_bytes"], 0)

    def test_unverified_target_blocks_only_the_cases_that_use_it(self):
        with patch("lurker_lab.suites.planning.capacity.allocated_target", side_effect=ValueError("unverified")):
            result = case_capacity(self.roots, "/lab/job", self.environment, "debian",
                                   {"operation": "workspace-check", "phase": "source"})
        self.assertFalse(result["ready"])
        self.assertEqual(result["error"], "target-allocation-unavailable")

    def test_release_admission_uses_private_temporary_path_and_native_cache(self):
        result = self.measure("release-build", phase="build")
        self.assertTrue(result["ready"])
        self.assertEqual(result["paths"]["temporary"]["path"], "/lab/job/temporary")
        self.assertEqual(result["paths"]["native-cache"]["additional_bytes"], 6 * GIB)
        self.assertEqual(result["budget_kind"], "stage-estimate")

    def test_installation_measurement_uses_the_native_prefix(self):
        for host, prefix in (("debian", "/usr/lib"), ("netbsd", "/usr/pkg"), ("freebsd", "/usr/local"),
                             ("macos", "/opt/srv/build/lurker/protected/macos-apps")):
            with self.subTest(host=host):
                result = self.measure("package-install", phase="install", host=host)
                self.assertEqual(result["paths"]["installation"]["path"], prefix)
                self.assertTrue(result["admission_enforced"])

    def test_isolated_runtime_and_gentoo_installation_measure_their_own_volumes(self):
        for operation, host, path in (
                ("file-dependencies", "dragonflybsd", "/srv/build/lurker/protected/lab/e11"),
                ("admit-product", "gentoo", "/var/db/pkg"),
                ("admit-product", "gentoo", "/srv/build/lurker/protected/gentoo-candidates"),
                ("admit-product", "gentoo", "/srv/build/lurker/protected/gentoo-distfiles")):
            def space(current):
                return observed(current, RESERVE, 2) if current == path else observed(current)
            with self.subTest(path=path), patch("lurker_lab.common.capacity.volume", side_effect=space):
                result = case_capacity(self.roots, "/lab/job", self.environment, host,
                                       dict(phase="exercise", operation=operation))
                self.assertFalse(result["ready"])
                self.assertTrue(result["filesystems"]["1"]["ready"])
                self.assertFalse(result["filesystems"]["2"]["ready"])

    def test_file_runtime_keeps_one_budget_on_a_shared_volume(self):
        for host in ("macos", "netbsd", "fedora"):
            result = self.measure("file-dependencies", host=host)
            self.assertEqual(result["filesystems"]["1"]["required_bytes"], 2 * GIB + 128 * MIB + RESERVE)
            self.assertEqual("isolated-runtime" in result["paths"], host != "macos")

    def test_finalization_records_low_space_without_an_admission_gate(self):
        result = self.measure("package-cycle", phase="finalize", free=0)
        self.assertFalse(result["ready"])
        self.assertFalse(result["admission_enforced"])
        self.assertTrue(all(item["additional_bytes"] == 0 for item in result["paths"].values()))

    def test_mac_changed_keyfile_uses_the_full_image_budget(self):
        from lurker_lab.suites.macos.macos_keyfile_case import macos_keyfile_recipe
        with patch('lurker_lab.common.capacity.volume', side_effect=observed):
            report = case_capacity(self.roots, '/lab/job', self.environment, 'macos', macos_keyfile_recipe(True))
        self.assertEqual(report['paths']['work']['additional_bytes'], GIB)

    def test_native_mac_guardian_demand_uses_the_selected_image_size(self):
        parameters = {'image_mib': 2176, 'negative': False}
        recipe = {'operation': 'macos-native-guardian', 'phase': 'exercise', 'parameters': parameters}
        with patch('lurker_lab.common.capacity.volume', side_effect=lambda path: observed(path, 4 * GIB)):
            positive = case_capacity(self.roots, '/lab/job', self.environment, 'macos', recipe)
            refusal = case_capacity(self.roots, '/lab/job', self.environment, 'macos',
                                    recipe | {'parameters': parameters | {'negative': True}})
        self.assertFalse(positive['ready'])
        self.assertEqual(positive['paths']['work']['additional_bytes'], 4352 * 1024**2)
        self.assertFalse(refusal['ready'])
        self.assertEqual(refusal['paths']['work'], positive['paths']['work'])

    def test_mac_v01_budgets_the_image_for_every_veracrypt_filesystem(self):
        with patch('lurker_lab.common.capacity.volume', side_effect=observed):
            for filesystem in FILESYSTEMS:
                with self.subTest(filesystem=filesystem):
                    recipe = macos_veracrypt_storage_recipe(filesystem)
                    report = case_capacity(self.roots, '/lab/job', self.environment, 'macos', recipe)
                    self.assertTrue(report['ready'])
                    self.assertEqual(report['paths']['work']['additional_bytes'], recipe['parameters']['image_mib'] * 2 * 1024**2)
                    if filesystem == 'exfat':
                        self.assertEqual(report['paths']['work']['additional_bytes'], GIB)

    def test_mac_partition_refuses_insufficient_space_for_the_full_image(self):
        for operation in ('macos-partition-storage', 'macos-device-policy'):
            result = self.measure(operation, phase='exercise', free=GIB, host='macos')
            self.assertFalse(result['ready'])
            self.assertEqual(result['paths']['work']['additional_bytes'], 768 * MIB)
            self.assertEqual(result['filesystems']['1']['required_bytes'], 896 * MIB + RESERVE)

    def test_x11_accounts_for_native_keyboard_temporary_files_without_blocking_other_cases(self):
        def native(path):
            return observed(path, 0, 2) if str(path) == "/tmp" else observed(path)
        with patch("lurker_lab.common.capacity.volume", side_effect=native):
            result = case_capacity(self.roots, "/lab/job", self.environment, "dragonflybsd",
                                   {"operation": "desktop-smoke", "phase": "exercise"})
            independent = case_capacity(self.roots, "/lab/job", self.environment, "dragonflybsd",
                                        {"operation": "script-tests", "phase": "source"})
        self.assertFalse(result["ready"])
        self.assertEqual(result["filesystems"]["2"]["paths"], ["x11-temporary"])
        self.assertTrue(independent["ready"])

    def test_desktop_storage_budgets_both_the_private_display_and_encrypted_fixture(self):
        result = self.measure('desktop-storage', phase='exercise')
        self.assertTrue(result['ready'])
        self.assertEqual(result['paths']['encrypted-fixture']['additional_bytes'], GIB)
        self.assertEqual(result['paths']['x11-temporary']['additional_bytes'], 64 * 1024**2)

    def test_mac_desktop_storage_budgets_its_private_work_image(self):
        result = self.measure('desktop-storage', phase='exercise', host='macos')
        self.assertEqual(result['paths']['work']['additional_bytes'], GIB)
        self.assertNotIn('x11-temporary', result['paths'])
        self.assertNotIn('encrypted-fixture', result['paths'])

    def test_storage_measures_the_protected_fixture_filesystem_before_product_create(self):
        def native(path):
            return observed(path, RESERVE, 2) if str(path).startswith("/srv/build/lurker/protected/lab/") else observed(path)
        for host,directory in (('debian','storage-fixtures'),('freebsd','freebsd-storage-fixtures')):
            for operation in ('cli-storage','helper-storage'):
                with patch("lurker_lab.common.capacity.volume", side_effect=native) as probe:
                    result = case_capacity(self.roots, "/lab/job", self.environment, host,
                                           {"operation": operation, "phase": "exercise"})
                probe.assert_any_call('/srv/build/lurker/protected/lab/'+directory)
                self.assertFalse(result["ready"])
                self.assertEqual(result["paths"]["encrypted-fixture"]["additional_bytes"], GIB)
                self.assertFalse(result["filesystems"]["2"]["ready"])

    def test_file_policy_refusal_has_its_own_space_without_a_protected_storage_fixture(self):
        def native(path):
            return observed(path, 0, 2) if str(path).startswith("/srv/build/lurker/protected/lab/") else observed(path, 2 * GIB)
        with patch("lurker_lab.common.capacity.volume", side_effect=native):
            result = case_capacity(self.roots, "/lab/job", self.environment, "debian",
                                   {"operation": "linux-create-policy", "phase": "exercise"})
        self.assertTrue(result["ready"])
        self.assertEqual(result["paths"]["work"]["additional_bytes"], GIB)
        self.assertNotIn("encrypted-fixture", result["paths"])

    def test_device_policy_reserves_the_protected_backing_filesystem_before_allocating_a_loop(self):
        def native(path):
            return observed(path,RESERVE,2) if str(path).startswith('/srv/build/lurker/protected/lab/') else observed(path)
        with patch('lurker_lab.common.capacity.volume',side_effect=native):
            result=case_capacity(self.roots,'/lab/job',self.environment,'debian',
                                 {'operation':'linux-device-policy','phase':'exercise'})
        self.assertFalse(result['ready']);self.assertEqual(result['paths']['policy-device']['additional_bytes'],GIB)
        self.assertEqual(result['filesystems']['2']['paths'],['policy-device'])
