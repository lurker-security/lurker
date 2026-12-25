"""Check release of the original R03 session without a native process or image."""

from pathlib import Path
from subprocess import CompletedProcess, PIPE
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.macos.macos_folder_recovery import close_session, release, release_mount


class FailedCloseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source, self.point = self.root / "source", self.root / "mount"
        for path in (self.source, self.point):
            path.mkdir(mode=0o700)
        self.underlay = mount_root_metadata(self.point.lstat())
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
        close_session(dict(binding=self.binding, underlay=self.underlay, cli="/cli", sha256="original"),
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
        request = dict(job=str(self.root), case="case", before=dict(schema=1, valid=True, images=[], disks=[]), backing={}, image=[1, 2])
        with (patch("lurker_lab.suites.macos.macos_plain_apfs.MacPlainAPFSImage", return_value=fake) as image,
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
            self.assertEqual(fake.source_identity, (1, 2))
            self.assertEqual(fake.verify_source.call_count, 4)

    def test_recovery_rejects_a_replacement_image_before_any_native_command(self):
        payload = self.root / "cases/case/payload"
        payload.mkdir(parents=True)
        source = payload / "backing.dmg"
        source.write_bytes(b"initial")
        info = source.stat()
        source.rename(payload / "original")
        source.write_bytes(b"replacement")
        source.chmod(0o600)
        request = dict(job=str(self.root), case="case", before={}, image=[info.st_dev, info.st_ino])
        with self.assertRaisesRegex(ValueError, "original image"):
            release(request)
        self.command.assert_not_called()
        self.mounts.assert_not_called()

    def test_replaced_mount_directory_stops_close(self):
        self.point.rename(self.root / "original")
        self.point.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "changed before close"):
            self.close()
        self.command.assert_not_called()

    def test_mount_directory_replaced_during_close_stops_release(self):
        def replace(*args, **kwargs):
            self.point.rename(self.root / "original")
            self.point.mkdir(mode=0o700)
            return CompletedProcess([], 1, b"", b"Backend did not confirm a clean close")
        self.command.side_effect = replace
        with self.assertRaisesRegex(ValueError, "session remains"):
            self.close()

    def test_only_recorded_source_can_close(self):
        self.close()
        self.assertEqual(self.command.call_args.args[0], ["/cli", "unmount", "--method", "cryfs", str(self.source)])
        self.assertEqual(self.sessions.call_count, 2)

    def test_close_uses_the_recorded_directory_method(self):
        self.binding["backend"] = "gocryptfs"
        self.close()
        self.assertEqual(self.command.call_args.args[0], ["/cli", "unmount", "--method", "gocryptfs", str(self.source)])

    def test_lsof_accepts_only_the_recorded_monitor(self):
        from lurker_lab.suites.macos.macos_folder_recovery import check_references

        prefix = "/opt/srv/build/lurker/protected/macos-apps/" + "1" * 32
        probe = dict(prefix=prefix, path=prefix + "/Lurker.app/Contents/MacOS/lurker")
        target = Mock()
        reference = ("p44\x00\nftxt\x00n" + probe["path"] + "\x00\n").encode()
        for code, data, error, accepted in ((0, reference, b"", True), (1, reference, b"", True),
                                            (1, b"", b"", False), (1, reference, b"warning", False),
                                            (0, reference + reference.replace(b"p44", b"p49"), b"", False)):
            target.transport.run.return_value = CompletedProcess([], code, data, error)
            if accepted:
                check_references(target, "1" * 32, probe, 44)
            else:
                with self.assertRaises(ValueError):
                    check_references(target, "1" * 32, probe, 44)

    def fence(self):
        from hashlib import sha256
        import os

        self.binding["backend"] = "cryptomator"
        directory = self.root / self.binding["name"]
        directory.mkdir(mode=0o700)
        self.point.chmod(0)
        self.addCleanup(self.point.chmod, 0o700)
        info = self.point.lstat()
        fence = dict(armed=True, identity=dict(device=info.st_dev, inode=info.st_ino), owner=os.getuid(),
                     original_mode=0o700)
        atomic_json(directory / "session.json", dict(fence=fence))
        atomic_json(directory / "backend-result.json", dict(code=None, signal=9, closed_ack=False))
        cli = "/Lurker.app/Contents/MacOS/lurker"
        argv = [cli, "--lurker-folder-supervisor", str(directory),
                "/Lurker.app/Contents/Helpers/lurker-cryptomator", "mount", "5"]
        self.processes.observe.return_value = (b"token", 1, argv)
        self.processes.token.return_value = b"token"
        request = dict(binding=self.binding, underlay=self.underlay, cli=cli, sha256="original", fence=sha256(b"token").hexdigest())
        return lambda: close_session(request, self.root, self.source, self.point, self.processes)

    def test_only_cli_close_can_release_the_original_fence(self):
        close = self.fence()

        def restore(*args, **kwargs):
            self.point.chmod(0o700)
            (self.root / self.binding["name"]).rename(self.root / "removed")
            return CompletedProcess([], 1, b"", b"Backend did not confirm a clean close")

        self.command.side_effect = restore
        close()
        self.processes.observe.assert_called_once_with(44, self.binding["monitor"], "/Lurker.app/Contents/MacOS/lurker")
        self.command.assert_called_once()
        self.assertEqual(self.command.call_args.args[0][1:], ["unmount", "--method", "cryptomator", str(self.source)])

    def test_stale_token_stops_the_close(self):
        close = self.fence()
        self.processes.token.return_value = b"different"
        with self.assertRaisesRegex(ValueError, "monitor changed"):
            close()
        self.command.assert_not_called()

    def test_changed_fenced_directory_stops_the_close(self):
        close = self.fence()
        self.point.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "monitor changed"):
            close()
        self.command.assert_not_called()

    def test_fence_needs_proof_of_restored_permissions(self):
        close = self.fence()
        with self.assertRaisesRegex(ValueError, "session remains"):
            close()
        self.command.assert_called_once()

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
