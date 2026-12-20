import unittest

from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_zfs_backing import normal_reboot_import
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_payload_profile import NETBSD_ZFS_REBOOT, storage_payload_profile
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class NetBSDZFSRebootTests(unittest.TestCase):
    def test_recipe_and_payload_require_cgd_zfs(self):
        recipe = netbsd_reboot_recipe('N06')
        self.assertEqual(recipe, storage_case_recipe('netbsd', 'N06', filesystem='zfs', backend='cgd'))
        self.assertEqual(recipe['key'], PLATFORM_REBOOT_KEYS['netbsd'])
        self.assertEqual(storage_payload_profile(NETBSD_ZFS_REBOOT)['inner_filesystem'], 'zfs')

    def test_force_or_missing_export_cannot_prove_a_normal_import(self):
        pool = 'lurker_123-456-789'
        export = f'2026-01-01.12:00:00 zpool export {pool}'
        opening = (f'2026-01-01.12:01:00 zpool import -d /var/run/lurker-run/0/bsd/zfs-{pool} '
                   f'-N -o cachefile=none -o readonly=off {pool}')
        self.assertTrue(normal_reboot_import(f'{export}\n{opening}\n', pool))
        self.assertFalse(normal_reboot_import(opening, pool))
        self.assertFalse(normal_reboot_import(f"{export}\n{opening.replace(' -N ', ' -f -N ')}\n", pool))

    def test_later_normal_import_cannot_hide_an_earlier_forced_import(self):
        pool = 'lurker_123-456-789'
        export = f'2026-01-01.12:00:00 zpool export {pool}'
        opening = (f'2026-01-01.12:01:00 zpool import -d /var/run/lurker-run/0/bsd/zfs-{pool} '
                   f'-N -o cachefile=none -o readonly=off {pool}')
        create = f'2026-01-01.11:59:59 zpool create -f {pool} /dev/cgd0a'
        self.assertTrue(normal_reboot_import(f'{create}\n{export}\n{opening}\n{export}\n{opening}\n', pool))
        for option in ('-f -N', '-Nf'):
            with self.subTest(option=option):
                forced = opening.replace(' -N ', f' {option} ')
                self.assertFalse(normal_reboot_import(f'{create}\n{export}\n{forced}\n{export}\n{opening}\n', pool))
