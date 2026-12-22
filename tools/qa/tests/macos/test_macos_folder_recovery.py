"""Check release of the original R03 session without a native process or image."""

from pathlib import Path
from subprocess import CompletedProcess, PIPE
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.suites.macos.macos_folder_recovery import close_session, release, release_mount


class FailedCloseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source, self.point = self.root / "source", self.root / "mount"
        for path in (self.source, self.point):
            path.mkdir(mode=0o700)
        self.binding = dict(backend="cryfs", name="session-1-2", source=str(self.source), mountpoint=str(self.point),
                            worker=dict(pid=42), monitor=dict(pid=44))
        self.processes = Mock()
        self.processes.info.return_value = None
        self.sessions = self.enterContext(patch("lurker_lab.suites.directories.directory_preferences.case_sessions",
                                                side_effect=[[self.binding], []]))
        self.bound = self.enterContext(patch("lurker_lab.suites.bsd.bsd_worker_loss.bound_worker_session",
                                             return_value=self.binding))
        self.enterContext(patch("lurker_lab.suites.macos.macos_guard.trusted_path", return_value="/cli"))
        self.enterContext(patch("lurker_lab.common.records.sha256_file", return_value="original"))
        self.mounts = self.enterContext(patch("subprocess.check_output", return_value=""))
        self.command = self.enterContext(patch("subprocess.run", return_value=CompletedProcess(
            [], 1, b"", b"Backend did not confirm a clean close")))

    def close(self):
        close_session(dict(binding=self.binding, cli="/cli", sha256="original"),
                      self.root, self.source, self.point, self.processes)

    def test_only_the_original_login_python_can_load_the_frozen_suite(self):
        launch = self.root / "launch/macos/request.json"
        archive = self.root / "tools.zip"
        archive.write_bytes(b"verified worker")
        atomic_json(launch, dict(python="/login/python", tools_path="/work/tools.zip", tools_sha256=sha256_file(archive)))
        image = str(Path(self.binding["source"]).parents[2] / "backing.dmg")
        target = Mock(job=self.root, output=self.root)
        with patch("lurker_lab.suites.macos.macos_folder_recovery.run", return_value=dict(closed=True, image=image)) as run:
            self.assertEqual(release_mount(target, self.root, dict(binding=self.binding)), image)
            self.assertEqual(run.call_args.args[1], "/login/python")
            self.assertFalse(run.call_args.kwargs.get("admin"))
            archive.write_bytes(b"other worker")
            with self.assertRaisesRegex(ValueError, "archive changed"):
                release_mount(target, self.root, dict(binding=self.binding))
            run.assert_called_once()

    def test_native_close_keeps_the_ejection_message_private_and_never_repeats_a_detach(self):
        payload = self.root / "cases/case/payload"
        payload.mkdir(parents=True)
        fake = Mock(source=payload / "backing.dmg", directory=payload / "backing/data")
        request = dict(job=str(self.root), case="case", before=dict(schema=1, valid=True, images=[], disks=[]), backing={})
        with (patch("lurker_lab.suites.macos.macos_plain_apfs.MacPlainAPFSImage", return_value=fake) as image,
              patch("lurker_lab.suites.macos.macos_plain_apfs.image_identity"),
              patch("lurker_lab.suites.macos.macos_worker_identity.DarwinProcesses"),
              patch("lurker_lab.suites.macos.macos_folder_recovery.close_session"),
              patch("lurker_lab.suites.directories.directory_preferences.directory_runtime"),
              patch("lurker_lab.common.formats.macos_images.image_inventory", side_effect=[["test"], []]),
              patch("lurker_lab.suites.macos.macos_state.disk_inventory", return_value=[])):
            self.assertTrue(release(request)["closed"])
            lifecycle = image.call_args.args[0]
            lifecycle.native("detach", ["test-detach"])
            self.mounts.assert_called_with(["test-detach"], stderr=PIPE)
            self.assertTrue(release(request)["closed"])
            fake.retire.assert_called_once_with("recovery")

    def test_only_recorded_source_can_close(self):
        self.close()
        self.assertEqual(self.command.call_args.args[0], ["/cli", "unmount", "--method", "cryfs", str(self.source)])
        self.assertEqual(self.sessions.call_count, 2)

    def test_close_uses_the_recorded_directory_method(self):
        self.binding["backend"] = "gocryptfs"
        self.close()
        self.assertEqual(self.command.call_args.args[0], ["/cli", "unmount", "--method", "gocryptfs", str(self.source)])

    def test_other_methods_cannot_trigger_a_close(self):
        self.binding["backend"] = "auto"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.close()
        self.command.assert_not_called()

    def test_changed_session_blocks_close(self):
        self.bound.return_value = self.binding | dict(name="session-3-4")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.close()
        self.command.assert_not_called()

    def test_mount_or_live_monitor_blocks_close(self):
        self.mounts.return_value = f"disk on {self.point} (apfs)"
        with self.assertRaisesRegex(ValueError, "active"):
            self.close()
        self.mounts.return_value = ""
        self.processes.info.side_effect = [None, object()]
        with self.assertRaisesRegex(ValueError, "active"):
            self.close()
        self.command.assert_not_called()

    def test_busy_message_or_remaining_session_blocks_release(self):
        self.command.return_value.stderr = b"busy"
        with self.assertRaisesRegex(ValueError, "lost backend"):
            self.close()
        self.command.return_value.stderr = b"Backend exit result is unavailable"
        self.sessions.side_effect = [[self.binding], [self.binding]]
        with self.assertRaisesRegex(ValueError, "remains"):
            self.close()
