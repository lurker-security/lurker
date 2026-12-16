from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.capacity import GIB, case_capacity
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.linux.linux_tagged_mount import tagged_mount_recipe
from lurker_lab.suites.linux.linux_tagged_mount_control import TaggedSource, check
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.worker import required_capabilities


class TaggedMountTests(unittest.TestCase):
    def test_selection_keeps_the_package_dependency_and_linux_admission(self):
        registry = supported_operations("archlinux")
        catalog, rows = development_catalog(["archlinux"], "1" * 64, registry, suite="linux-tagged-mount")
        case, = [row for row in rows if row["id"] == "L06"]
        self.assertEqual((catalog["kind"], len(rows)), ("tagged-mount-pilot", 9))
        self.assertEqual(case["requires"][0].split("/")[:2], ["archlinux", "B05"])
        self.assertEqual(required_capabilities(catalog["recipes"][case["recipe_sha256"]]), {"kernel.module.dm_crypt"})
        with self.assertRaisesRegex(ValueError, "requires Linux"):
            development_catalog(["macos"], "1" * 64, supported_operations("macos"), suite="linux-tagged-mount")

    def test_capacity_reserves_two_images_on_the_assigned_work_filesystem(self):
        with patch("lurker_lab.suites.planning.capacity.allocation_capacity", return_value={"ready": False}) as measure:
            capacity = case_capacity({"result_root": "/results"}, "/assigned/work", {"HOME": "/qa", "TMPDIR": "/tmp"},
                                     "archlinux", tagged_mount_recipe("archlinux"))
        self.assertEqual(measure.call_args.args[0]["work"], ("/assigned/work", 2 * GIB))
        self.assertTrue(capacity["admission_enforced"])

    def test_close_uses_the_installed_cli_tag_and_regular_file_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = TaggedSource("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup",
                                   root, root / "run", "l06-0123456789abcdef-target")
            with patch.object(fixture, "identify"), patch.object(fixture, "closed", return_value=True), \
                 patch.object(fixture, "execute_product", return_value=0) as command:
                self.assertTrue(fixture.close("privileged"))
            self.assertEqual(command.call_args.args[0], [
                "/usr/lib/lurker/bin/lurker", "unmount", "--privileged", "--type", "luks", "-t",
                "l06-0123456789abcdef-target", str(root / "volume.img"),
            ])

    def test_control_read_occurs_between_the_two_source_closes(self):
        ledger = Mock()
        target = Mock(claim=(8, 147), **{"identify.return_value": (12, ("253:1", "/dev/loop12", "8:1", 147), "lurker_target")})
        control = Mock(claim=(8, 148), content=b"control", **{"identify.return_value": (13, ("253:2", "/dev/loop13", "8:1", 148), "lurker_control")})
        ledger.attach_mock(target.close, "close_target")
        ledger.attach_mock(control.payload, "read_control")
        ledger.attach_mock(control.close, "close_control")
        self.assertTrue(all(check(target, control)))
        self.assertEqual([call[0] for call in ledger.mock_calls], ["close_target", "read_control", "close_control"])
        control.payload.assert_called_once_with("privileged", content=b"control")

    def test_timed_out_product_keeps_its_original_process_identity(self):
        root = Path("/assigned/work")
        fixture = TaggedSource("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup",
                               root, root / "run", "l06-0123456789abcdef-target")
        process = Mock(pid=321)
        process.wait.side_effect = subprocess.TimeoutExpired(["lurker"], 120)
        birth = {"pid": 321, "start_ticks": 457}
        with patch("lurker_lab.suites.linux.linux_tagged_mount_control.subprocess.Popen", return_value=process), \
             patch("lurker_lab.suites.linux.linux_tagged_mount_control.linux_process_identity", return_value=birth):
            with self.assertRaises(subprocess.TimeoutExpired):
                fixture.execute_product(["lurker"])
        self.assertEqual(fixture.timeout_process, birth)
        self.assertFalse(fixture.cleanup_owned())
        process.kill.assert_not_called()
        process.terminate.assert_not_called()

    def test_shared_loop_is_rejected_before_the_first_close(self):
        target = Mock(claim=(8, 147), **{"identify.return_value": (12, ("253:1", "/dev/loop12", "8:1", 147), "lurker_target")})
        control = Mock(claim=(8, 148), **{"identify.return_value": (13, ("253:2", "/dev/loop12", "8:1", 148), "lurker_control")})
        self.assertFalse(all(check(target, control)))
        target.close.assert_not_called()
        control.close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
