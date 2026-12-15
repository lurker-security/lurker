import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import platform
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, confirmed_pkg_handoff, guard_owner


class PkgOwnerControls(unittest.TestCase):
    def owner(self):
        return {'schema': 1, 'token': 'a'*32, 'operation': 'native-control', 'machine': 'b'*64,
                'boot': '{ sec = 1234567890, usec = 123 } native date', 'uid': 1300, 'host_id': 'freebsd'}

    def test_wrong_platform_root_uid_or_malformed_owner_fails_before_filesystem_access(self):
        for system, uid, change in (('Linux', 0, {}), ('FreeBSD', 1300, {}), ('FreeBSD', 0, {'uid': True}),
                                    ('FreeBSD', 0, {'host_id': 'dragonflybsd'}), ('FreeBSD', 0, {'token': 'a'*31}),
                                    ('FreeBSD', 0, {'operation': '../root'}), ('FreeBSD', 0, {'boot': 'unknown'})):
            with self.subTest(change=change), patch('platform.system', return_value=system), patch('os.geteuid', return_value=uid), \
                    patch('lurker_lab.suites.packages.pkg_guard.root_path') as paths:
                with self.assertRaises(ValueError):
                    guard_owner(self.owner() | change)
                paths.assert_not_called()

    def test_time_units_ranges_and_unknown_text_are_rejected(self):
        self.assertEqual(boot_fields(self.owner()['boot'], 'FreeBSD'), (1234567890, 123))
        self.assertEqual(boot_fields('{ sec = 1234567890, nsec = 999999999 } date', 'DragonFly'), (1234567890, 999999999))
        for system, value in (('FreeBSD', '{ sec = 1234, usec = 1000000 } date'), ('DragonFly', self.owner()['boot']),
                              ('FreeBSD', 'date\n'), ('Linux', self.owner()['boot'])):
            with self.assertRaises(ValueError):
                boot_fields(value, system)

    def test_forged_token_machine_and_boot_fail_the_active_owner_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'machine-id').write_text('native-inert-machine\n')
            owner = self.owner() | {'machine': hashlib.sha256(b'machine-id:native-inert-machine').hexdigest()}
            (root / 'owner.json').write_text(json.dumps(owner))
            (root / 'token').write_text(owner['token'])
            def native_path(value, directory=False, single=False):
                return root if directory else root / Path(value).name
            with patch('platform.system', return_value='FreeBSD'), patch('os.geteuid', return_value=0), \
                    patch('lurker_lab.suites.packages.pkg_guard.root_path', side_effect=native_path), \
                    patch.object(Path, 'is_file', return_value=True), patch('pwd.getpwuid'), \
                    patch('lurker_lab.suites.packages.pkg_guard.boot_matches', return_value=True):
                self.assertEqual(guard_owner(owner), owner)
                for change in ({'token': 'c'*32}, {'machine': 'd'*64}, {'boot': owner['boot'].replace('1234567890', '1234567891')}):
                    with self.assertRaises(ValueError):
                        guard_owner(owner | change)
                with patch('lurker_lab.suites.packages.pkg_guard.boot_matches', return_value=False), self.assertRaisesRegex(ValueError, 'boot identity'):
                    guard_owner(owner)


    def test_dragonfly_handoff_requires_the_original_owner_and_current_timespec(self):
        with tempfile.TemporaryDirectory() as directory:
            active = Path(directory)
            marker = active / 'reboot-handoff'
            marker.mkdir()
            owner = self.owner() | {'host_id': 'dragonflybsd', 'boot': '{ sec = 1234567890, nsec = 1 } native date'}
            current = '{ sec = 1234567891, nsec = 2 } native date'
            (marker / 'from').write_text(owner['boot'])
            (marker / 'boot').write_text(current)
            (marker / 'owner.json').write_text(json.dumps(owner))
            (marker / 'release').write_text('same-kernel')
            with (patch('lurker_lab.suites.packages.pkg_guard.root_path', side_effect=lambda path, **kwargs: path),
                  patch('os.uname', return_value=SimpleNamespace(release='same-kernel')),
                  patch('lurker_lab.suites.packages.pkg_guard.boot_matches', side_effect=lambda boot: boot == current)):
                self.assertTrue(confirmed_pkg_handoff(active, owner, 'DragonFly'))
                self.assertFalse(confirmed_pkg_handoff(active, owner | {'token': 'c' * 32}, 'DragonFly'))
                (marker / 'boot').write_text(owner['boot'])
                self.assertFalse(confirmed_pkg_handoff(active, owner, 'DragonFly'))


@unittest.skipUnless(platform.system() in {'FreeBSD', 'DragonFly'}, 'native FreeBSD or DragonFly boot ABI is required')
class NativePkgBootControls(unittest.TestCase):
    def test_boot_time_matches_the_machine_lock_without_a_privileged_subprocess(self):
        expected = subprocess.check_output(['/sbin/sysctl', '-n', 'kern.boottime'], text=True).strip()
        self.assertTrue(boot_matches(expected))
        seconds, _ = boot_fields(expected, platform.system())
        self.assertFalse(boot_matches(expected.replace('sec = ' + str(seconds) + ',', 'sec = ' + str(seconds + 1) + ',', 1)))
