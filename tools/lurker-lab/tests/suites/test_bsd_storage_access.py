import errno
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd_file_lifecycle import observe_pathconf_feature
from lurker_lab.suites.bsd_storage_access import (ACTIONS, BASES, administrator_bsd_access_source,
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

    def test_permission_requires_a_reached_parent_and_an_unrelated_unprivileged_identity(self):
        parent = {'device': 1, 'inode': 20}
        result = {'parent': parent, 'uid': 123, 'euid': 123, 'gid': 124, 'egid': 124, 'groups': [124],
                  'observations': dict.fromkeys(ACTIONS, errno.EACCES)}
        self.assertTrue(unrelated_bsd_access_denied(result, parent, 123, 124))
        for value in (result | {'groups': [124, 0]}, result | {'euid': 0}, result | {'parent': {}},
                      result | {'observations': result['observations'] | {'open-root': errno.ENOENT}},
                      result | {'observations': result['observations'] | {'open-page-write': 0}}):
            self.assertFalse(unrelated_bsd_access_denied(value, parent, 123, 124))
