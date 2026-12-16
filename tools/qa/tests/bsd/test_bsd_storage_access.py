import errno
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd.bsd_directory_access import observe_unrelated_directory
from lurker_lab.suites.bsd.bsd_file_lifecycle import observe_pathconf_feature
from lurker_lab.suites.bsd.bsd_storage_access import (ACTIONS, BASES, administrator_bsd_access_source,
                                                  unrelated_bsd_access_denied)


class BSDStorageAccessTests(unittest.TestCase):
    def test_optional_filesystem_feature_needs_a_native_observation(self):
        with patch('os.pathconf_names', {'PC_ACL_EXTENDED': 2, 'PC_ACL_NFS4': 3}):
            selectors = ('PC_ACL_EXTENDED', 'PC_ACL_NFS4')
            with patch('os.fpathconf', side_effect=[0, 1]):
                self.assertEqual(observe_pathconf_feature(7, selectors)['status'], 'supported')
            with patch('os.fpathconf', side_effect=[0, OSError(errno.EOPNOTSUPP, 'unsupported')]):
                self.assertEqual(observe_pathconf_feature(7, selectors)['status'], 'unsupported')
            with patch('os.fpathconf', return_value=-1):
                self.assertEqual(observe_pathconf_feature(7, selectors)['status'], 'unknown')
            self.assertEqual(observe_pathconf_feature(7, ('PC_REFLINK',))['status'], 'unknown')

    def test_access_probe_source_embeds_each_native_guard_and_fixed_fixture(self):
        for system, base in BASES.items():
            with self.subTest(system=system):
                source = administrator_bsd_access_source(system)
                compile(source, '<bsd-access-probe>', 'exec')
                self.assertIn(f'BASE = {base!r}', source)
                self.assertIn('def guard_owner', source)
                self.assertIn('drop_control_user(foreign)', source)
                self.assertNotIn('from lurker_lab', source)
                source = administrator_bsd_access_source(system, directory=True)
                compile(source, '<bsd-directory-access-probe>', 'exec')
                self.assertIn("probe_bsd_directory_access(load_json(raw), mount_leaf='mount')", source)
                self.assertIn('drop_control_user(foreign, observe_groups=process_groups)', source)
                self.assertIn('Unrelated user did not read the assigned traversal control', source)
                source = administrator_bsd_access_source(system, directory=True, mount_leaf='mnt')
                self.assertIn("probe_bsd_directory_access(load_json(raw), mount_leaf='mnt')", source)
                with self.assertRaises(ValueError):
                    administrator_bsd_access_source(system, directory=True, mount_leaf='other')

    def test_confirmed_reboot_is_specific_to_the_assigned_directory_probes(self):
        for system, handoff in (('NetBSD', 'confirmed_bsd_handoff'), ('OpenBSD', 'confirmed_bsd_handoff'),
                                ('DragonFly', 'confirmed_pkg_handoff'), ('FreeBSD', 'confirmed_pkg_handoff')):
            source = administrator_bsd_access_source(system, directory=True, allow_confirmed_reboot=True)
            compile(source, '<bsd-reboot-directory-access>', 'exec')
            self.assertIn(f'def {handoff}', source)
            self.assertIn("mount_leaf='mount', allow_confirmed_reboot=True", source)
        for system, directory, leaf in (('NetBSD', False, 'mount'), ('NetBSD', True, 'mnt'), ('Darwin', True, 'mount')):
            with self.subTest(system=system, directory=directory, leaf=leaf), self.assertRaises(ValueError):
                administrator_bsd_access_source(system, directory=directory, mount_leaf=leaf, allow_confirmed_reboot=True)

    def test_directory_access_restores_the_original_parent_when_sharing_the_control_fails(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root).resolve()
            mount = parent / 'mount'
            mount.mkdir(mode=0o700)
            case = Mock(retained=[])
            life = SimpleNamespace(case=case, point=mount, identity=SimpleNamespace(uid=os.getuid(), system='NetBSD'),
                                   sudo='/usr/pkg/bin/sudo', admin='/usr/pkg/bin/python3.15', owner={}, environment={})
            user = SimpleNamespace(pw_uid=234, pw_gid=235)

            def operation(label, command, cwd, environment, **kwargs):
                self.assertEqual((label, cwd), ('directory-unrelated-access', parent))
                self.assertEqual(parent.stat().st_mode, 0o40711)
                self.assertEqual((parent / 'traversal-control').read_bytes(), b'Lurker traversal control\n')
                raise OSError('test interruption')

            case.operation.side_effect = operation
            with self.assertRaisesRegex(OSError, 'test interruption'):
                observe_unrelated_directory(life, user)
            self.assertEqual(parent.stat().st_mode, 0o40700)
            self.assertEqual(list(parent.iterdir()), [mount])

    def test_permission_requires_a_reached_parent_and_an_unrelated_unprivileged_identity(self):
        parent = {'device': 1, 'inode': 20}
        result = {'parent': parent, 'uid': 123, 'euid': 123, 'gid': 124, 'egid': 124, 'groups': [124],
                  'observations': dict.fromkeys(ACTIONS, errno.EACCES)}
        self.assertTrue(unrelated_bsd_access_denied(result, parent, 123, 124))
        for value in (result | {'groups': [124, 0]}, result | {'euid': 0}, result | {'parent': {}},
                      result | {'observations': result['observations'] | {'open-root': errno.ENOENT}},
                      result | {'observations': result['observations'] | {'open-page-write': 0}}):
            self.assertFalse(unrelated_bsd_access_denied(value, parent, 123, 124))

    def test_mac_access_can_allow_root_read_while_requiring_payload_denial(self):
        source = administrator_bsd_access_source('Darwin', directory=True)
        compile(source, '<mac-directory-access-probe>', 'exec')
        self.assertIn('def trusted_path', source)
        self.assertIn('def guard_owner', source)
        with self.assertRaises(ValueError):
            administrator_bsd_access_source('Darwin')

        parent = {'device': 1, 'inode': 20}
        observations = dict.fromkeys(ACTIONS, errno.EACCES) | {'open-root': 0}
        result = {'parent': parent, 'uid': 123, 'euid': 123, 'gid': 124, 'egid': 124, 'groups': [],
                  'observations': observations}
        self.assertFalse(unrelated_bsd_access_denied(result, parent, 123, 124))
        self.assertTrue(unrelated_bsd_access_denied(result, parent, 123, 124, allow_root_read=True))
        exposed = result | {'observations': observations | {'open-page-read': 0}}
        self.assertFalse(unrelated_bsd_access_denied(exposed, parent, 123, 124, allow_root_read=True))

    def test_administrator_owned_traversal_mode_is_specific_to_the_freebsd_guardian(self):
        source = administrator_bsd_access_source('FreeBSD', directory=True, trusted_parent=True)
        compile(source, '<freebsd-guardian-directory-access>', 'exec')
        self.assertIn("probe_bsd_directory_access(load_json(raw), mount_leaf='mount', trusted_parent=True)", source)
        self.assertIn('Unrelated user did not read the assigned traversal control', source)
        for system, directory in (('Darwin', True), ('OpenBSD', True), ('FreeBSD', False)):
            with self.subTest(system=system, directory=directory), self.assertRaises(ValueError):
                administrator_bsd_access_source(system, directory=directory, trusted_parent=True)
