import hashlib
import json
from pathlib import Path
import platform
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_guard import administrator_python, boot_identity, guard_owner, root_directory, root_path


class NetbsdOwnerControls(unittest.TestCase):
    def owner(self):
        return {'schema': 1, 'token': 'a'*32, 'operation': 'native-control', 'machine': 'b'*64,
                'boot': '1234567890', 'uid': 1300, 'host_id': 'netbsd'}

    def test_other_platform_root_uid_and_malformed_owner_fail_before_filesystem_access(self):
        for system, uid, change in [('Linux', 0, {}), ('NetBSD', 1300, {}), ('NetBSD', 0, {'uid': True}),
                                    ('NetBSD', 0, {'host_id': 'freebsd'}), ('NetBSD', 0, {'boot': 'time=1234'}),
                                    ('NetBSD', 0, {'token': 'a'*31}), ('NetBSD', 0, {'operation': '../transaction'})]:
            with self.subTest(system=system, uid=uid, change=change), patch('platform.system', return_value=system), \
                    patch('os.geteuid', return_value=uid), patch('lurker_lab.suites.netbsd.netbsd_guard.root_path') as paths:
                with self.assertRaises(ValueError):
                    guard_owner(self.owner() | change)
                paths.assert_not_called()

    def test_forged_lock_boot_and_machine_cannot_pass_the_active_owner_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'machine-id').write_text('native-inert-machine\n')
            owner = self.owner() | {'machine': hashlib.sha256(b'machine-id:native-inert-machine').hexdigest()}
            (root/'owner.json').write_text(json.dumps(owner))
            (root/'token').write_text(owner['token'])

            def native_path(value, directory=False, single=False):
                return root if directory else root/Path(value).name

            with patch('platform.system', return_value='NetBSD'), patch('os.geteuid', return_value=0), \
                    patch('lurker_lab.suites.netbsd.netbsd_guard.root_path', side_effect=native_path), \
                    patch.object(Path, 'is_file', return_value=True), patch('pwd.getpwuid'), \
                    patch('lurker_lab.suites.netbsd.netbsd_guard.boot_identity', return_value=owner['boot']):
                self.assertEqual(guard_owner(owner), owner)
                for change in ({'token': 'c'*32}, {'boot': '1234567891'}, {'machine': 'd'*64}):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        guard_owner(owner | change)
                (root/'token').write_text('e'*32)
                with self.assertRaises(ValueError):
                    guard_owner(owner)

    def test_python_selection_refuses_user_controlled_interpreter(self):
        with patch.object(Path, 'exists', return_value=True), patch.object(Path, 'resolve', return_value=Path('/usr/pkg/bin/python3.15')), \
                patch('lurker_lab.suites.netbsd.netbsd_guard.root_path', side_effect=ValueError('unsafe interpreter')):
            with self.assertRaisesRegex(ValueError, 'unsafe interpreter'):
                administrator_python()

    def test_only_the_confirmed_boot_can_use_the_original_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / 'reboot-handoff'
            marker.mkdir()
            (root / 'machine-id').write_text('native-inert-machine\n')
            owner = self.owner() | {'machine': hashlib.sha256(b'machine-id:native-inert-machine').hexdigest()}
            boot = '1234567891'
            (root / 'owner.json').write_text(json.dumps(owner))
            (root / 'token').write_text(owner['token'])
            (marker / 'owner.json').write_text(json.dumps(owner))
            (marker / 'from').write_text(owner['boot'])
            (marker / 'boot').write_text(boot)
            (marker / 'release').write_text('same-kernel')

            def native_path(value, directory=False, single=False):
                path = Path(value)
                if directory:
                    return root
                return (marker if path.parent.name == 'reboot-handoff' else root) / path.name

            with (patch('platform.system', return_value='NetBSD'), patch('os.geteuid', return_value=0),
                  patch('os.uname', return_value=SimpleNamespace(release='same-kernel')),
                  patch('lurker_lab.suites.netbsd.netbsd_guard.root_path', side_effect=native_path),
                  patch.object(Path, 'is_file', return_value=True), patch('pwd.getpwuid'),
                  patch('lurker_lab.suites.netbsd.netbsd_guard.boot_identity', return_value=boot)):
                with self.assertRaisesRegex(ValueError, 'boot identity changed'):
                    guard_owner(owner)
                self.assertEqual(guard_owner(owner, allow_confirmed_reboot=True), owner)
                (marker / 'release').write_text('different-kernel')
                with self.assertRaisesRegex(ValueError, 'boot identity changed'):
                    guard_owner(owner, allow_confirmed_reboot=True)

    def test_explicit_native_tool_group_does_not_apply_to_its_parents_or_other_files(self):
        tool = Path('/usr/bin/fstat')
        regular = SimpleNamespace(st_uid=0, st_gid=2, st_mode=stat.S_IFREG | 0o2555, st_nlink=1)
        directory = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755, st_nlink=1)

        def observe(path):
            return regular if path == tool else directory

        with (patch.object(Path, 'resolve', autospec=True, side_effect=lambda path, **kwargs: path),
              patch.object(Path, 'lstat', autospec=True, side_effect=observe),
              patch.object(Path, 'stat', autospec=True, side_effect=observe)):
            self.assertEqual(root_path(tool, file_gid=2), tool)
            with self.assertRaises(ValueError):
                root_path(tool)
            for changed, field, value in ((regular, 'st_uid', 1300), (regular, 'st_mode', regular.st_mode | 0o020),
                                          (directory, 'st_gid', 2), (directory, 'st_mode', directory.st_mode | 0o002)):
                with self.subTest(field=field, value=value), patch.object(changed, field, value), self.assertRaises(ValueError):
                    root_path(tool, file_gid=2)


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD administrator paths and sysctl ABI are required')
class NativeNetbsdGuardControls(unittest.TestCase):
    def test_native_timespec_matches_the_ssh_lock_boot_value(self):
        actual = subprocess.check_output(['/sbin/sysctl', '-n', 'kern.boottime'], text=True).strip()
        self.assertEqual(boot_identity(), actual)

    def test_native_base_hardlinks_are_valid_but_not_single_link_records(self):
        tool = root_path('/usr/bin/cksum')
        self.assertGreater(tool.stat().st_nlink, 1)
        with self.assertRaises(ValueError):
            root_path(tool, single=True)

    def test_user_paths_and_creation_under_untrusted_parent_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root/'tool'
            file.write_text('inert')
            for value in (file, Path('/usr/bin/../bin/cksum')):
                with self.subTest(path=str(value)), self.assertRaises(ValueError):
                    root_path(value)
            child = root/'must-not-exist'
            with self.assertRaises(ValueError):
                root_directory(child)
            self.assertFalse(child.exists())

    def test_native_python_uses_only_the_isolated_standard_library(self):
        selected = administrator_python()
        result = subprocess.run([selected, '-I', '-S', '-B', '-c',
                                 'import json,sys;print(json.dumps([sys.executable,list(sys.version_info[:2])]))'],
                                capture_output=True, check=True, timeout=10)
        value = json.loads(result.stdout)
        self.assertEqual(value[0], selected)
        self.assertGreaterEqual(value[1], [3, 11])
        self.assertEqual(result.stderr, b'')
