import subprocess
import unittest

from lurker_lab.common.netbsd_zfs_shutdown import SHUTDOWN_ORDER

from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_zfs_backing import normal_reboot_import
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_payload_profile import NETBSD_ZFS_REBOOT, storage_payload_profile
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class NetBSDZFSRebootTests(unittest.TestCase):
    def test_shutdown_order_accepts_only_the_unselected_startup_warning(self):
        hook = "/etc/rc.d/lurker_qa_zfs"
        runtime = "/etc/rc.d/lurker_runtime"
        warning = f"rcorder: requirement `FILESYSTEMS' in file `{runtime}' has no providers."
        script = """set -eu
target=/etc/rc.d/lurker_qa_zfs
scripts=unused
items=$1
diagnostic=$2
code=$3
rcorder() {
    if test -n "$diagnostic"; then printf '%s\n' "$diagnostic" >&2; fi
    printf '%s\n' "$items"
    return "$code"
}
""" + SHUTDOWN_ORDER
        for items, message, status, ok in (
                (hook, "", 0, True), (hook, warning, 1, True), (hook + "\n" + runtime, warning, 1, False),
                (hook, warning, 2, False), (hook, warning + "\nother", 1, False),
                (hook, warning.replace("FILESYSTEMS", "zfs"), 1, False), ("/other", warning, 1, False)):
            with self.subTest(items=items, message=message, status=status):
                result = subprocess.run(["/bin/sh", "-c", script, "check", items, message, str(status)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, ok)
                if ok:
                    self.assertEqual(result.stdout.strip(), hook)
                    self.assertEqual(result.stderr.strip(), message)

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
