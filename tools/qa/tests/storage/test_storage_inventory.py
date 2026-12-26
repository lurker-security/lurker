import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.storage.storage_inventory import (ADAPTERS, CleanupInventory, capture_storage,
    directory_runtime, runtime_root, source_tracking, untracked_source)


class StorageInventoryControls(unittest.TestCase):
    def test_only_the_granted_source_can_block_a_refusal_check(self):
        case = Mock()
        source = "/case/image"
        with (tempfile.TemporaryDirectory() as name, patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=name))):
            self.assertTrue(untracked_source(case, source, "empty", required=True))
            root = Path(name).resolve() / ".lurker"
            root.mkdir(mode=0o700)
            session = root / "session"
            session.mkdir(mode=0o700)
            foreign = session / "image"
            foreign.mkdir(mode=0o700)
            record = dict(name="volume", mapping="/native/mapping", owner="privileged")
            atomic_json(foreign / "record", dict(record, source="/other-user-data/image"))
            original = (foreign / "record").read_bytes()
            self.assertTrue(untracked_source(case, source, "unrelated", required=True))
            own = session / "image-1"
            own.mkdir(mode=0o700)
            atomic_json(own / "record", dict(record, source=source))
            self.assertEqual(source_tracking(source), dict(record, state="tracked"))
            self.assertFalse(untracked_source(case, source, "after"))
            case.block.assert_not_called()
            self.assertFalse(untracked_source(case, source, "before", required=True))
            case.block.assert_called_once()
            case.add_evidence.assert_called_with("before", {"state": "tracked"})
            self.assertNotIn("other-user-data", str(case.mock_calls))
            self.assertEqual((foreign / "record").read_bytes(), original)
            case.operation.assert_not_called()

    def test_tracking_ignores_links_and_rejects_ambiguous_mappings(self):
        with (tempfile.TemporaryDirectory() as name, patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=name))):
            root = Path(name) / ".lurker"
            root.mkdir(mode=0o700)
            session = root / "session"
            session.mkdir(mode=0o700)
            source = "/case/vault"
            record = dict(source=source, name="volume", mapping="/mapping", owner="unprivileged")
            atomic_json(root / "record", record)
            (session / "vault").symlink_to(root)
            self.assertEqual(source_tracking(source), {"state": "absent"})
            for suffix in ("1", "2"):
                entry = session / ("vault-" + suffix)
                entry.mkdir(mode=0o700)
                atomic_json(entry / "record", record)
            self.assertEqual(source_tracking(source), {"state": "ambiguous"})
            session.chmod(0o755)
            self.assertEqual(source_tracking(source), {"state": "unavailable"})

    def test_account_state_is_shared_across_cli_environments_and_never_created(self):
        for system, adapter in ADAPTERS.items():
            with (self.subTest(system=system), tempfile.TemporaryDirectory() as name,
                  patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=name)),
                  patch.dict(os.environ, HOME="/other")):
                base = Path(name).resolve() / ".lurker"
                self.assertEqual(directory_runtime(), base / "run/folders")
                self.assertEqual(runtime_root("session"), base / "session")
                self.assertEqual(adapter.session_tracking(), "absent")
                self.assertFalse(base.exists())
                base.mkdir(mode=0o700)
                directory = base / "session"
                directory.mkdir(mode=0o700)
                self.assertEqual(adapter.session_tracking(), "empty")
                (directory / "other").touch()
                self.assertEqual(adapter.session_tracking(), "occupied")
                directory.chmod(0o755)
                self.assertEqual(adapter.session_tracking(), "unavailable")
                self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
                (base / "run").symlink_to(name)
                with self.assertRaises(ValueError):
                    directory_runtime()

    def test_openbsd_processes_come_only_from_the_bound_administrator_record(self):
        observer = ADAPTERS["OpenBSD"]
        source = {"device": 3, "inode": 91}
        session = dict(source="/vault", mountpoint="/point", backend="cryfs", source_identity=source,
                       process={"pid": 900}, supervisor={"pid": 801})
        with patch("lurker_lab.suites.storage.storage_inventory.case_sessions", side_effect=AssertionError()):
            rows = observer.directory_processes("/vault", "/point", "cryfs", source, sessions=[session])
            self.assertEqual(rows, [900, 801])
            with self.assertRaises(ValueError):
                observer.directory_processes("/vault", "/other", "cryfs", source, sessions=[session])

    def test_unsafe_parent_blocks_observation(self):
        with (tempfile.TemporaryDirectory() as name,
              patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=name))):
            (Path(name) / ".lurker").symlink_to(name)
            for adapter in ADAPTERS.values():
                self.assertEqual(adapter.session_tracking(), "unavailable")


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
