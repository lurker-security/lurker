import subprocess
import unittest
from unittest.mock import Mock

from lurker_lab.common.netbsd_zfs_shutdown import SHUTDOWN_ORDER

from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_zfs_backing import enable_cgd_zfs, normal_reboot_import
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from lurker_lab.suites.storage.storage_payload_profile import NETBSD_ZFS_REBOOT, storage_payload_profile
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class NetBSDZFSRebootTests(unittest.TestCase):
    def test_both_vault_cases_request_zfs_and_keep_an_unsuccessful_observation(self):
        identity = Mock(system='NetBSD', sudo='/usr/pkg/bin/sudo')
        for code, reboot in (('V01', False), ('N06', False), ('N06', True)):
            case = Mock(recipe=storage_case_recipe('netbsd', code, filesystem='zfs', backend='cgd'), retained=[])
            case.operation.return_value = dict(status='completed', exit=0)
            enable_cgd_zfs(case, identity, {}, after_reboot=reboot)
            name, argv = case.operation.call_args.args[:2]
            self.assertEqual(name, ('reboot-' if reboot else '') + 'enable-netbsd-zfs')
            self.assertEqual(argv[:-1], [identity.sudo, '-n', '/bin/sh', '-ec'])
            self.assertLess(argv[-1].index('/sbin/modstat'), argv[-1].index('/sbin/modload zfs'))
            case.block.assert_not_called()
            case.operation.return_value['exit'] = 1
            enable_cgd_zfs(case, identity, {}, after_reboot=reboot)
            case.block.assert_called_once_with('setup', {'capability': 'netbsd.zfs-module'})
            self.assertEqual(case.check.called, reboot)

    def test_other_cgd_filesystems_cannot_load_zfs(self):
        case = Mock(recipe=storage_case_recipe('netbsd', 'V01', filesystem='fat32', backend='cgd'))
        with self.assertRaises(ValueError):
            enable_cgd_zfs(case, Mock(system='NetBSD'), {})
        case.operation.assert_not_called()

    def test_shutdown_order_requires_a_successful_check(self):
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
                (hook, "", 0, True), (hook, warning, 1, False), (hook + "\n" + runtime, warning, 1, False),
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
