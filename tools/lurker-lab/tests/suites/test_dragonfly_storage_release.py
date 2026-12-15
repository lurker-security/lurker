import unittest

from lurker_lab.suites.dragonfly.dragonfly_storage_release import dragonfly_mapper_names


class DragonFlyStorageReleaseTests(unittest.TestCase):
    def test_mapper_listing_distinguishes_absent_present_and_ambiguous(self):
        self.assertEqual(dragonfly_mapper_names('No devices found\n'), set())
        self.assertEqual(dragonfly_mapper_names('lurker_one\t(37, 5)\nlurker_two\t(37, 6)\n'),
                         {'lurker_one', 'lurker_two'})
        for listing in ('', 'stat failed\n', 'lurker_one\t(37, 5)\nlurker_one\t(37, 6)\n'):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                dragonfly_mapper_names(listing)
