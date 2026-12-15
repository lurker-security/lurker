"""Verify the expected DragonFly gocryptfs capacity and process observations."""

import unittest

from lurker_lab.suites.dragonfly.dragonfly_go_evidence import gocryptfs_caller_process, gocryptfs_capacity_matches


class DragonFlyGoEvidenceTests(unittest.TestCase):
    def test_capacity_accepts_only_the_same_capacity_rounded_down_by_less_than_a_page(self):
        rounded = {'page_bytes': 4096, 'backing_bytes': 8192 + 512, 'mount_bytes': 8192,
                   'mount_block_bytes': 4096, 'mount_fragment_bytes': 4096}
        self.assertTrue(gocryptfs_capacity_matches(rounded))
        for changed in ({'mount_bytes': 4096}, {'mount_bytes': 12288}, {'mount_fragment_bytes': 512},
                        {'backing_bytes': 0, 'mount_bytes': 0}):
            with self.subTest(changed=changed):
                self.assertFalse(gocryptfs_capacity_matches(rounded | changed))

    def test_engine_requires_the_recorded_birth_and_all_three_caller_user_ids(self):
        session = {'pid': 42, 'birth': '1796986000:15'}
        engine = {'pid': 42, 'birth_sec': 1796986000, 'birth_usec': 15, 'zombie': False,
                  'uid': 1001, 'ruid': 1001, 'svuid': 1001}
        self.assertTrue(gocryptfs_caller_process(session, engine, 1001))
        for changed in ({'pid': 43}, {'birth_usec': 16}, {'zombie': True}, {'uid': 0}, {'ruid': 0}, {'svuid': 0}):
            with self.subTest(changed=changed):
                self.assertFalse(gocryptfs_caller_process(session, engine | changed, 1001))
