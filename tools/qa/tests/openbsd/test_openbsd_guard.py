import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.openbsd_guard import administrator_python, boot_identity, guard_owner, root_directory, root_path


class OpenbsdOwnerControls(unittest.TestCase):
    def owner(self):
        return {'schema': 1, 'token': 'a'*32, 'operation': 'native-control', 'machine': 'b'*64,
                'boot': '1234567890', 'uid': 1300, 'host_id': 'openbsd'}

    def test_other_platform_login_uid_and_malformed_owner_fail_before_path_access(self):
        for system, uid, change in [('Linux', 0, {}), ('OpenBSD', 1300, {}), ('OpenBSD', 0, {'uid': True}),
                                    ('OpenBSD', 0, {'host_id': 'netbsd'}), ('OpenBSD', 0, {'boot': 'time=1234'}),
                                    ('OpenBSD', 0, {'token': 'a'*31}), ('OpenBSD', 0, {'operation': '../transaction'})]:
            with self.subTest(system=system, uid=uid, change=change), patch('platform.system', return_value=system), \
                    patch('os.geteuid', return_value=uid), patch('lurker_lab.common.openbsd_guard.root_path') as paths:
                with self.assertRaises(ValueError):
                    guard_owner(self.owner() | change)
                paths.assert_not_called()

    def test_forged_active_token_machine_or_boot_cannot_pass_owner_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'machine-id').write_text('native-inert-machine\n')
            owner = self.owner() | {'machine': hashlib.sha256(b'machine-id:native-inert-machine').hexdigest()}
            (root/'owner.json').write_text(json.dumps(owner))
            (root/'token').write_text(owner['token'])
            with patch('platform.system', return_value='OpenBSD'), patch('os.geteuid', return_value=0), \
                    patch('lurker_lab.common.openbsd_guard.root_path', side_effect=lambda value, directory=False, single=False: root if directory else root/Path(value).name), \
                    patch.object(Path, 'is_file', return_value=True), patch('pwd.getpwuid'), \
                    patch('lurker_lab.common.openbsd_guard.boot_identity', return_value=owner['boot']):
                self.assertEqual(guard_owner(owner), owner)
                for change in ({'token': 'c'*32}, {'boot': '1234567891'}, {'machine': 'd'*64}):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        guard_owner(owner | change)
                (root/'token').write_text('e'*32)
                with self.assertRaises(ValueError):
                    guard_owner(owner)

    def test_original_owner_requires_explicit_confirmation_on_the_new_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / 'reboot-handoff'
            marker.mkdir()
            machine = 'native-inert-machine'
            owner = self.owner() | {'machine': hashlib.sha256(('machine-id:' + machine).encode()).hexdigest()}
            boot = '1234567891'
            (root / 'machine-id').write_text(machine)
            (root / 'owner.json').write_text(json.dumps(owner))
            (root / 'token').write_text(owner['token'])
            (marker / 'owner.json').write_text(json.dumps(owner))
            (marker / 'from').write_text(owner['boot'])
            (marker / 'release').write_text('same-kernel')

            def native_path(value, directory=False, single=False):
                path = Path(value)
                if directory:
                    return root
                return (marker if path.parent.name == 'reboot-handoff' else root) / path.name

            with (patch('platform.system', return_value='OpenBSD'), patch('os.geteuid', return_value=0),
                  patch('os.uname', return_value=SimpleNamespace(release='same-kernel')),
                  patch('lurker_lab.common.openbsd_guard.root_path', side_effect=native_path),
                  patch.object(Path, 'is_file', return_value=True), patch('pwd.getpwuid'),
                  patch('lurker_lab.common.openbsd_guard.boot_identity', return_value=boot)):
                with self.assertRaisesRegex(ValueError, 'boot identity changed'):
                    guard_owner(owner, allow_confirmed_reboot=True)
                (marker / 'boot').write_text(boot)
                with self.assertRaisesRegex(ValueError, 'boot identity changed'):
                    guard_owner(owner)
                self.assertEqual(guard_owner(owner, allow_confirmed_reboot=True), owner)

    def test_user_controlled_native_python_is_refused(self):
        directory = Path('/usr/local/bin')
        target = directory / 'python3.15'
        with (patch.object(Path, 'resolve', return_value=target),
              patch('lurker_lab.common.openbsd_configuration.protected_path',
                    side_effect=[directory, ValueError('unsafe interpreter')]) as checked):
            with self.assertRaisesRegex(ValueError, 'unsafe interpreter'):
                administrator_python()
            checked.assert_called_with(target)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD administrator paths and sysctl ABI are required')
class NativeOpenbsdGuardControls(unittest.TestCase):
    def test_native_timeval_matches_the_existing_machine_lock_boot_value(self):
        actual = subprocess.check_output(['/sbin/sysctl', '-n', 'kern.boottime'], text=True).strip()
        self.assertEqual(boot_identity(), actual)

    def test_root_bin_owned_base_tools_and_native_hardlinks_are_preserved(self):
        tool = root_path('/usr/sbin/pkg_create')
        self.assertEqual(tool.stat().st_gid, 7)
        self.assertGreater(tool.stat().st_nlink, 1)
        with self.assertRaises(ValueError):
            root_path(tool, single=True)

    def test_untrusted_files_and_parents_cannot_become_administrator_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'user-file'
            path.write_bytes(b'inert')
            with self.assertRaises(ValueError):
                root_path(path)
            child = Path(directory)/'must-not-exist'
            with self.assertRaises(ValueError):
                root_directory(child)
            self.assertFalse(child.exists())

    def test_selected_os_python_uses_only_the_isolated_standard_library(self):
        selected = administrator_python()
        result = subprocess.run([selected, '-I', '-S', '-B', '-c',
                                 'import json,sys;print(json.dumps([sys.executable,list(sys.version_info[:2])]))'],
                                capture_output=True, check=True, timeout=10)
        actual = json.loads(result.stdout)
        self.assertEqual(actual[0], selected)
        self.assertGreaterEqual(actual[1], [3, 11])
        self.assertEqual(result.stderr, b'')
