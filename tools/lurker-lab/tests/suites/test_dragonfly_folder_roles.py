"""Check that each observed DragonFly worker belongs to its original monitor."""

import unittest

from lurker_lab.suites.dragonfly.dragonfly_folder_roles import dragonfly_folder_roles_match


class DragonFlyFolderRoleTests(unittest.TestCase):
    def setUp(self):
        self.monitor = {'pid': 108, 'birth_sec': 1796986000, 'birth_usec': 20, 'zombie': False,
                        'uid': 0, 'ruid': 0, 'svuid': 0}
        self.worker = {'pid': 109, 'ppid': 108, 'birth_sec': 1796986000, 'birth_usec': 21, 'zombie': False,
                       'uid': 1401, 'ruid': 1401, 'svuid': 1401}
        self.session = {'backend': 'gocryptfs', 'process': {'pid': 109, 'birth': '1796986000:21'},
                        'supervisor': {'pid': 108, 'birth': '1796986000:20'}}

    def test_requires_the_recorded_parent_and_distinct_live_process_births(self):
        self.assertTrue(dragonfly_folder_roles_match(self.session, self.worker, self.monitor, 1401))
        for changed in ({'ppid': 120}, {'birth_usec': 22}, {'zombie': True}, {'uid': 0}):
            with self.subTest(changed=changed):
                self.assertFalse(dragonfly_folder_roles_match(self.session, self.worker | changed, self.monitor, 1401))
        self.assertFalse(dragonfly_folder_roles_match(self.session, self.worker, self.monitor | {'birth_usec': 22}, 1401))

    def test_only_the_cryfs_worker_uses_root(self):
        root_worker = self.worker | {'uid': 0, 'ruid': 0, 'svuid': 0}
        cryfs = self.session | {'backend': 'cryfs'}
        cryptomator = self.session | {'backend': 'cryptomator'}
        self.assertTrue(dragonfly_folder_roles_match(cryfs, root_worker, self.monitor, 1401))
        self.assertFalse(dragonfly_folder_roles_match(cryfs, self.worker, self.monitor, 1401))
        self.assertTrue(dragonfly_folder_roles_match(cryptomator, self.worker, self.monitor, 1401))
        self.assertFalse(dragonfly_folder_roles_match(cryptomator, root_worker, self.monitor, 1401))
