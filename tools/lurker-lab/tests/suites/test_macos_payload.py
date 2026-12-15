import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites.macos.macos_payload import MacImageMountProbe, run_phase


class MacPayloadMountControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.probe = MacImageMountProbe(str(self.root), 'disk10s1', 'f892bf47-0ee8-11ee-be56-0242ac120002')
        self.descriptor = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.descriptor)

    def test_held_descriptor_and_named_mount_match_the_apfs_block_device(self):
        st_dev = os.fstat(self.descriptor).st_dev
        block = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=st_dev)
        with patch('lurker_lab.suites.macos.macos_payload.os.stat', return_value=block):
            observed = self.probe.identity(str(self.root), self.descriptor)
            self.assertEqual(observed['filesystem'], 'apfs')
            self.assertEqual(observed['root']['device'], st_dev)
            self.assertEqual(observed['source'], '/dev/disk10s1')
            self.assertFalse(observed['readonly'])
            self.probe.same_mount(self.descriptor, observed)

    def test_foreign_descriptor_device_is_rejected(self):
        st_dev = os.fstat(self.descriptor).st_dev
        block = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=st_dev + 1)
        with patch('lurker_lab.suites.macos.macos_payload.os.stat', return_value=block):
            with self.assertRaisesRegex(ValueError, 'admitted Mac block device'):
                self.probe.identity(str(self.root), self.descriptor)

    def test_fuse_and_native_fat_payload_use_the_admitted_mount_and_refuse_read_only(self):
        mount = {'mountpoint': str(self.root / 'mount'), 'filesystem': 'fuse-t', 'system': 'Darwin', 'readonly': False}
        compiled = {'library': 'controlled fixture'}
        request = {'schema': 1, 'phase': 'append', 'journal': str(self.root / 'journal'),
                   'inputs': str(self.root / 'inputs'), 'mount': mount, 'compiled': compiled}
        guard = MagicMock()
        with (patch('lurker_lab.suites.macos.macos_payload.platform.system', return_value='Darwin'),
              patch('lurker_lab.suites.macos.macos_payload.os.getuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.os.geteuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.load_payload_inputs') as inputs,
              patch('lurker_lab.suites.macos.macos_payload.NativeMountProbe') as probe,
              patch('lurker_lab.suites.macos.macos_payload.MountGuard', return_value=guard) as held,
              patch('lurker_lab.suites.macos.macos_payload.run_payload_phase') as run):
            self.assertIs(run_phase(request), run.return_value)
            probe.assert_called_once_with(compiled)
            held.assert_called_once_with(mount['mountpoint'], mount, 501, probe=probe.return_value)
            run.assert_called_once_with(guard.__enter__.return_value, inputs.return_value, 'append', request['journal'])
            with self.assertRaisesRegex(ValueError, 'writable native mount identity'):
                run_phase(request | {'mount': mount | {'readonly': True}})
            run.assert_called_once()
            for kind in ('exfat', 'msdos'):
                native = mount | {'filesystem': kind, 'source': '/dev/disk4s1'}
                self.assertIs(run_phase(request | {'mount': native}), run.return_value)
                held.assert_called_with(native['mountpoint'], native, 501, probe=probe.return_value)
                with self.assertRaisesRegex(ValueError, 'writable native mount identity'):
                    run_phase(request | {'mount': native | {'readonly': True}})
            self.assertEqual(run.call_count, 3)

    def test_namespace_phase_uses_the_verified_apfs_mount_and_write_payload(self):
        mount = {'mountpoint': str(self.root / 'mnt'), 'volume': 'disk10s1', 'uuid': self.probe.uuid}
        Path(mount['mountpoint']).mkdir()
        request = {'schema': 1, 'phase': 'namespace', 'journal': str(self.root / 'namespace'),
                   'inputs': str(self.root / 'inputs'), 'mount': mount}
        guard = MagicMock()
        with (patch('lurker_lab.suites.macos.macos_payload.platform.system', return_value='Darwin'),
              patch('lurker_lab.suites.macos.macos_payload.os.getuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.os.geteuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.load_payload_inputs') as inputs,
              patch('lurker_lab.suites.macos.macos_payload.MacImageMountProbe') as probe,
              patch('lurker_lab.suites.macos.macos_payload.MountGuard', return_value=guard) as held,
              patch('lurker_lab.suites.macos.macos_payload.run_namespace_phase') as namespace):
            self.assertIs(run_phase(request), namespace.return_value)
            held.assert_called_once_with(mount['mountpoint'], probe.return_value.identity.return_value, 501,
                                         probe=probe.return_value)
            namespace.assert_called_once_with(guard.__enter__.return_value, inputs.return_value, 'write', request['journal'])

    def test_namespace_phase_accepts_the_verified_local_fskit_mount(self):
        mount = {'mountpoint': str(self.root / 'mnt'), 'filesystem': 'fuse-t', 'system': 'Darwin', 'readonly': False}
        compiled = {'library': 'controlled fixture'}
        request = {'schema': 1, 'phase': 'namespace', 'journal': str(self.root / 'namespace'),
                   'inputs': str(self.root / 'inputs'), 'mount': mount, 'compiled': compiled}
        guard = MagicMock()
        with (patch('lurker_lab.suites.macos.macos_payload.platform.system', return_value='Darwin'),
              patch('lurker_lab.suites.macos.macos_payload.os.getuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.os.geteuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.load_payload_inputs') as inputs,
              patch('lurker_lab.suites.macos.macos_payload.NativeMountProbe') as probe,
              patch('lurker_lab.suites.macos.macos_payload.MountGuard', return_value=guard) as held,
              patch('lurker_lab.suites.macos.macos_payload.run_namespace_phase') as namespace):
            self.assertIs(run_phase(request), namespace.return_value)
            held.assert_called_once_with(mount['mountpoint'], mount, 501, probe=probe.return_value)
            namespace.assert_called_once_with(guard.__enter__.return_value, inputs.return_value, 'write', request['journal'])
            with self.assertRaisesRegex(ValueError, 'writable native mount identity'):
                run_phase(request | {'mount': mount | {'filesystem': 'nfs'}})

    def test_sqlite_reopen_requires_an_admitted_apfs_mount_and_original_profile(self):
        mount = {'mountpoint': str(self.root / 'mnt'), 'volume': 'disk10s1', 'uuid': self.probe.uuid}
        Path(mount['mountpoint']).mkdir()
        profile = {'directory': {'inode': 3}, 'database': {'inode': 4}}
        request = {'schema': 1, 'phase': 'append', 'journal': str(self.root / 'sqlite'),
                   'expected_profile': profile, 'mount': mount}
        with (patch('lurker_lab.suites.macos.macos_payload.platform.system', return_value='Darwin'),
              patch('lurker_lab.suites.macos.macos_payload.os.getuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.os.geteuid', return_value=501),
              patch('lurker_lab.suites.macos.macos_payload.load_payload_inputs') as inputs,
              patch('lurker_lab.suites.macos.macos_payload.MacImageMountProbe') as probe,
              patch('lurker_lab.suites.macos.macos_payload.MountGuard') as held,
              patch('lurker_lab.suites.macos.macos_payload.run_mounted_sqlite') as sqlite):
            self.assertIs(run_phase(request), sqlite.return_value)
            held.assert_called_once_with(mount['mountpoint'], probe.return_value.identity.return_value, 501,
                                         probe=probe.return_value)
            sqlite.assert_called_once_with(held.return_value.__enter__.return_value, 'append', request['journal'], profile)
            inputs.assert_not_called()
            with self.assertRaisesRegex(ValueError, 'original profile identity'):
                run_phase(request | {'expected_profile': None})
            with self.assertRaisesRegex(ValueError, 'exact volume identity'):
                run_phase(request | {'mount': {'mountpoint': mount['mountpoint'], 'filesystem': 'fuse-t'}})
            sqlite.assert_called_once()
