from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_devices import FILE_DEVICE_MODES
from lurker_lab.suites.file_crypto.isolation_devfs import ROOT_BASE, device_mounts, device_rulesets, devfs_view, inspect_file_devfs, prepare_file_devfs, retire_file_devfs


class IsolationDevfsControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / 'dev').mkdir()

    def test_dragonfly_can_report_the_entire_private_mountpoint(self):
        from lurker_lab.suites.file_crypto.isolation_program import administrator_source
        point = Path(ROOT_BASE) / ('a'*32) / 'root/dev'
        self.assertLessEqual(len(str(point).encode()), 79)
        for phase in ('lifecycle', 'file-case'):
            self.assertIn(repr(ROOT_BASE), administrator_source('DragonFly', phase))

    def test_mount_inventory_requires_complete_unambiguous_native_rows(self):
        valid = '/dev/ada0p2 / ufs rw 1 1\ndevfs /owned/root/dev devfs rw 0 0\n/dev/boot /boot ufs rw 2 2\n'
        with patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query', return_value=valid):
            self.assertEqual(device_mounts(self.root)[1]['target'], '/owned/root/dev')
        for output in ('', 'unknown\n', valid+valid, 'devfs relative devfs rw 0 0\n'):
            with patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query', return_value=output), self.assertRaises(ValueError):
                device_mounts(self.root)

    def test_ruleset_inventory_rejects_default_repeated_or_out_of_range_ids(self):
        with patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query', return_value='1\n4\n'):
            self.assertEqual(device_rulesets(self.root), [1, 4])
        for output in ('0\n', '1\n1\n', '65536\n', 'unknown\n'):
            with patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query', return_value=output), self.assertRaises(ValueError):
                device_rulesets(self.root)

    def test_privilege_and_native_system_are_required_before_preparation(self):
        for system, uid in (('Linux', 0), ('Darwin', 0), ('FreeBSD', 1001), ('DragonFly', 1001)):
            with patch('platform.system', return_value=system), patch('os.geteuid', return_value=uid), \
                    patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query') as query, self.assertRaises(ValueError):
                prepare_file_devfs(self.root, self.root)
            query.assert_not_called()

    def test_changed_mount_or_rules_refuse_inspection_without_touching_other_mounts(self):
        target = str(self.root / 'dev')
        mount = {'source': 'devfs', 'target': target, 'type': 'devfs', 'options': 'rw'}
        lease = {'system': 'FreeBSD', 'mount': mount, 'rules': '100 hide\n', 'view': {}}
        with patch('platform.system', return_value='FreeBSD'), \
                patch('lurker_lab.suites.file_crypto.isolation_devfs.device_mounts', return_value=[mount | {'source': 'foreign'}]), \
                patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query') as query, self.assertRaisesRegex(ValueError, 'original native'):
            inspect_file_devfs(self.root, self.root, lease)
        query.assert_not_called()
        with patch('platform.system', return_value='FreeBSD'), \
                patch('lurker_lab.suites.file_crypto.isolation_devfs.device_mounts', return_value=[mount]), \
                patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query', return_value='unrelated rules\n'), \
                self.assertRaisesRegex(ValueError, 'active rules'):
            inspect_file_devfs(self.root, self.root, lease)

    def test_uncertain_original_mount_cannot_authorize_even_a_normal_unmount(self):
        for unprepared in (False, True):
            function = 'inspect_devfs_lease' if unprepared else 'inspect_file_devfs'
            with patch('lurker_lab.suites.file_crypto.isolation_devfs.'+function, side_effect=ValueError('changed mount')), \
                    patch('lurker_lab.suites.file_crypto.isolation_devfs.device_query') as query, \
                    patch('lurker_lab.suites.file_crypto.isolation_devfs.save_record') as save, self.assertRaises(ValueError):
                retire_file_devfs(self.root, self.root, {}, unprepared=unprepared)
            query.assert_not_called()
            save.assert_not_called()

    def test_only_fixed_device_names_and_matching_root_owned_nodes_enter_the_view(self):
        mounted = {'device': 100, 'inode': 1, 'mode': stat.S_IFDIR | 0o755, 'uid': 0, 'gid': 0, 'links': 2}
        information = {}
        sources = []
        for number, (path, mode) in enumerate(FILE_DEVICE_MODES.items(), 10):
            target = self.root / ('dev/ctty' if path == '/dev/tty' else path.lstrip('/'))
            target.touch()
            information[target] = SimpleNamespace(st_dev=100, st_ino=number, st_mode=stat.S_IFCHR | mode,
                                                  st_uid=0, st_gid=0, st_nlink=1, st_rdev=number)
            sources.append({'path': path, 'rdev': number})
        information[self.root/'dev'] = SimpleNamespace(st_dev=100, st_ino=1, st_mode=stat.S_IFDIR | 0o755,
                                                       st_uid=0, st_gid=0, st_nlink=2)
        (self.root/'dev/pts').mkdir()
        information[self.root/'dev/pts'] = SimpleNamespace(st_dev=100, st_ino=2, st_mode=stat.S_IFDIR | 0o755,
                                                           st_uid=0, st_gid=0, st_nlink=2)
        original = Path.lstat
        def observe(path):
            return information[path] if path in information else original(path)
        lease = {'system': 'FreeBSD', 'mounted': mounted, 'sources': sources}
        with patch.object(Path, 'lstat', observe):
            first = devfs_view(self.root, lease)
            self.assertEqual(len(first['nodes']), 4)
            (self.root/'dev/pts').rmdir()
            self.assertEqual(devfs_view(self.root, lease), first)
            (self.root/'dev/extra-disk').touch()
            with self.assertRaisesRegex(ValueError, 'unexpected device'):
                devfs_view(self.root, lease)
