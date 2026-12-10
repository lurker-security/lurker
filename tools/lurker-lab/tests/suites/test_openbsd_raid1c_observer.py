import unittest

from lurker_lab.suites.openbsd_raid1c_observer import administrator_raid1c_observer_source, online_raid1c


LISTING = """Volume      Status               Size Device
softraid0 0 Online           66838528 sd1     RAID1C
          0 Online           66838528 0:0.0   noencl <vnd0a>
          1 Online           66838528 0:1.0   noencl <vnd1a>
"""


class OpenBSDRaid1cObserverTests(unittest.TestCase):
    def test_online_array_identifies_two_distinct_native_members_in_order(self):
        self.assertEqual(online_raid1c(LISTING, 'sd1'),
                         {'disk': 'sd1', 'volume_bytes': 66838528, 'members': {
                             '0': {'unit': 'vnd0', 'bytes': 66838528}, '1': {'unit': 'vnd1', 'bytes': 66838528}}})
        compile(administrator_raid1c_observer_source(), 'OpenBSD RAID1C authority', 'exec')

    def test_refuses_foreign_malformed_or_degraded_native_arrays(self):
        for listing in (LISTING.replace('RAID1C', 'CRYPTO'), LISTING.replace('vnd1a', 'vnd0a'),
                        LISTING.replace('1 Online', '1 Offline'), LISTING.replace('sd1', 'sd2'),
                        LISTING.replace('1 Online           66838528', '1 Online           1000')):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                online_raid1c(listing, 'sd1')
