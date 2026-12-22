import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.storage.storage_inventory import ADAPTERS, CleanupInventory, capture_storage, directory_runtime, runtime_root


class StorageInventoryControls(unittest.TestCase):
    def test_private_environment_uses_the_system_root_or_the_login_fallback(self):
        system_root = SimpleNamespace(st_uid=0, st_mode=0o041777)
        user = SimpleNamespace(st_uid=1001, st_mode=0o040700)
        for name in ADAPTERS.keys() - {"Darwin"}:
            with (self.subTest(system=name), patch("platform.system", return_value=name),
                  patch("os.getuid", return_value=1001), patch.object(Path, "lstat") as query):
                base = Path("/run" if name == "Linux" else "/var/run")
                query.return_value = system_root
                self.assertEqual(directory_runtime(), base / "lurker-run/1001/folders")
                self.assertEqual(runtime_root("lurker-session"), base / "lurker-session/1001")
                query.side_effect = [FileNotFoundError, system_root, user] * 2
                self.assertEqual(directory_runtime(), Path("/tmp/lurker/1001/lurker-run/folders"))
                self.assertEqual(runtime_root("lurker-session"), Path("/tmp/lurker/1001/lurker-session"))
                query.side_effect = [FileNotFoundError, system_root, system_root]
                with self.assertRaises(ValueError):
                    directory_runtime()
                query.side_effect = PermissionError
                self.assertEqual(ADAPTERS[name].session_tracking(), "unavailable")

    def test_mac_tracking_requires_an_empty_private_directory_or_an_absent_one(self):
        with (tempfile.TemporaryDirectory() as name, patch("platform.system", return_value="Darwin"),
              patch("subprocess.check_output", return_value=os.fsencode(name) + b"\n") as query):
            check = ADAPTERS["Darwin"].session_tracking
            self.assertEqual(directory_runtime(), Path(name) / "lurker-run/folders")
            self.assertEqual(query.call_args.args[0][-1], "DARWIN_USER_CACHE_DIR")
            self.assertEqual(check(), "absent")
            self.assertEqual(query.call_args.args[0][-1], "DARWIN_USER_TEMP_DIR")
            directory = Path(name) / "lurker-session"
            directory.mkdir(mode=0o700)
            self.assertEqual(check(), "empty")
            (directory / "other").touch()
            self.assertEqual(check(), "occupied")
            (directory / "other").unlink()
            directory.chmod(0o755)
            self.assertEqual(check(), "unsafe")
            directory.rmdir()
            directory.symlink_to(name)
            self.assertEqual(check(), "unavailable")
            directory.unlink()
            query.return_value = b"missing\n"
            self.assertEqual(check(), "unavailable")
            query.side_effect = FileNotFoundError
            self.assertEqual(check(), "unavailable")

    def test_only_an_observed_process_exit_counts_as_absence(self):
        for name, adapter in ADAPTERS.items():
            with self.subTest(system=name):
                with patch("os.kill", side_effect=ProcessLookupError):
                    self.assertEqual(adapter.process(42), {"absent": True})
                with patch("os.kill", side_effect=PermissionError), self.assertRaises(PermissionError):
                    adapter.process(42)
                with patch("os.kill") as check, self.assertRaises(ValueError):
                    adapter.process(-42)
                check.assert_not_called()

    def test_linux_rejects_multiple_mounts_at_the_same_target(self):
        table = "1 0 0:1 / /point rw - tmpfs tmpfs rw\n2 1 0:2 / /point rw - fuse.cryfs vault rw\n"
        with patch("pathlib.Path.read_text", return_value=table), self.assertRaises(ValueError):
            ADAPTERS["Linux"].mount_present("/point")

    def test_linux_uses_native_mount_and_block_observations_without_a_command(self):
        case=SimpleNamespace(add_evidence=Mock())
        identity=SimpleNamespace(host_id='debian',system='Linux')
        native={'schema':1,'mounts':[{'id':1}],'devices':[{'name':'disk'}],'mount_namespace':'mnt:[1]'}
        with patch('platform.system',return_value='Linux'), patch('lurker_lab.suites.storage.storage_inventory.storage_state',return_value=native) as observe:
            command,value=capture_storage(case,None,identity,{},'storage-before')
        self.assertIsNone(command)
        self.assertEqual(value,{'valid':True,**native})
        case.add_evidence.assert_called_once_with('storage-before',value)
        observe.assert_called_once_with()

    def test_failed_linux_inventory_is_not_an_empty_successful_inventory(self):
        case=SimpleNamespace(add_evidence=Mock())
        with patch('platform.system',return_value='Linux'), patch('lurker_lab.suites.storage.storage_inventory.storage_state',side_effect=OSError('unavailable')):
            _,value=capture_storage(case,None,SimpleNamespace(host_id='debian',system='Linux'),{},'storage-before')
        self.assertIs(value['valid'],False)

    def test_every_bsd_uses_its_existing_complete_native_observer(self):
        for host,system,module in (('freebsd','FreeBSD','freebsd_smoke'), ('dragonflybsd','DragonFly','dragonfly_smoke'),
                                   ('netbsd','NetBSD','netbsd_smoke'), ('openbsd','OpenBSD','openbsd_smoke')):
            case,inputs,environment=object(),object(),{'HOME':'/private'}
            identity=SimpleNamespace(host_id=host,system=system)
            with patch('platform.system',return_value=system), patch('lurker_lab.suites.storage.storage_inventory.'+module+'.capture_state',return_value=('command',{'valid':True})) as observe:
                self.assertEqual(capture_storage(case,inputs,identity,environment,'before'),('command',{'valid':True}))
            observe.assert_called_once_with(case,inputs,identity,environment,'before')

    def test_mac_uses_only_the_existing_read_only_image_and_disk_observer(self):
        case,inputs,environment=object(),object(),{'HOME':'/private'}
        identity=SimpleNamespace(host_id='macos',system='Darwin')
        with patch('platform.system',return_value='Darwin'), patch('lurker_lab.suites.storage.storage_inventory.macos_smoke.capture_state',return_value=('command',{'valid':True})) as observe:
            capture_storage(case,inputs,identity,environment,'before')
        observe.assert_called_once_with(case,inputs,environment,'before')

    def test_cleanup_inventory_uses_declared_cleanup_even_after_a_failed_assertion(self):
        case=SimpleNamespace(cleanup_operation=Mock(return_value='receipt'), add_evidence=Mock(),
                             work='/private/work', operation=Mock(side_effect=AssertionError('ordinary action must not restart')))
        wrapper=CleanupInventory(case)
        self.assertEqual(wrapper.operation('storage-after',['/fixed/probe'],'/private',{},timeout_seconds=30),'receipt')
        case.cleanup_operation.assert_called_once_with('storage-after',['/fixed/probe'],'/private',{},timeout_seconds=30)
        self.assertEqual(wrapper.work,case.work)
        identity=SimpleNamespace(host_id='freebsd',system='FreeBSD')
        with patch('platform.system',return_value='FreeBSD'), patch('lurker_lab.suites.storage.storage_inventory.freebsd_smoke.capture_state',return_value=(None,{'valid':True})) as capture:
            capture_storage(case,None,identity,{},'storage-after',cleanup=True)
        self.assertIsInstance(capture.call_args.args[0],CleanupInventory)
        self.assertIs(capture.call_args.args[0].case,case)
        case.operation.assert_not_called()

    def test_foreign_runtime_or_wrong_distribution_identity_refuses_before_any_probe(self):
        for host,system,runtime in (('freebsd','FreeBSD','Linux'), ('macos','Linux','Linux'), ('debian','NetBSD','NetBSD')):
            with patch('platform.system',return_value=runtime), patch('lurker_lab.suites.storage.storage_inventory.storage_state',side_effect=AssertionError('must not probe')):
                with self.assertRaisesRegex(ValueError,'assigned native host'):
                    capture_storage(object(),None,SimpleNamespace(host_id=host,system=system),{},'before')
