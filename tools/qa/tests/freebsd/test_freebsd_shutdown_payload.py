import unittest

from lurker_lab.suites.freebsd.freebsd_shutdown_payload import check_before_reboot, mounted_target, pinned_files
from lurker_lab.suites.storage.payload_spec import payload_expectations


class FreeBSDShutdownPayloadTests(unittest.TestCase):
    def setUp(self):
        root = '/srv/build/lurker/protected/lab/freebsd-shutdown-fixture/test'
        self.mounted = {'status': 'mounted', 'account': 'fixture-login', 'boot': 'boot-2',
                        'mountpoint': root + '/mount', 'mounted_provider': '/dev/md1.eli',
                        'cohort_sha256': 'a' * 64, 'guest': {'machine': 'original-guest'},
                        'backing': {'path': root + '/vault.img', 'device': 7, 'inode': 145, 'bytes': 512 * 1024**2}}
        self.final = payload_expectations('verify')

    def test_exact_current_boot_caller_and_fixture_required(self):
        self.assertEqual(mounted_target(self.mounted, 'fixture-login', 'boot-2'),
                         (self.mounted['mountpoint'], '/dev/md1.eli'))
        for changed in ({'boot': 'boot-1'}, {'account': 'root'}, {'mountpoint': '/mnt/other'},
                        {'mounted_provider': '/dev/vtbd0p2.eli'},
                        {'backing': self.mounted['backing'] | {'path': self.mounted['mountpoint'] + '/image'}}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                mounted_target(self.mounted | changed, 'fixture-login', 'boot-2')

    def test_reopen_requires_original_append_result_and_matches_the_five_pins(self):
        original = self.mounted | {'boot': 'boot-1', 'mounted_provider': '/dev/md7.eli',
                                   'backing': self.mounted['backing'] | {'device': 9}}
        payload = {'phase': 'append', 'status': 'PASS', 'files': self.final}
        before = {'schema': 1, 'case': 'F06', 'status': 'PASS', 'mount': original, 'payload': payload}
        self.assertEqual(check_before_reboot(before, self.mounted), self.final)
        ufs_before = before | {'case': 'V10', 'mount': original | {'mount_filesystem': 'ufs'}}
        ufs_after = self.mounted | {'mount_filesystem': 'ufs'}
        self.assertEqual(check_before_reboot(ufs_before, ufs_after, case_id='V10'), self.final)
        with self.assertRaises(ValueError):
            check_before_reboot(ufs_before, self.mounted, case_id='V10')
        self.assertEqual(pinned_files('verify', payload | {'phase': 'verify'}), self.final)
        corrupt = self.final | {'second.txt': {'sha256': '0' * 64, 'bytes': 54}}
        for change in ({'mount': self.mounted}, {'mount': original | {'guest': {'machine': 'other'}}},
                       {'mount': original | {'backing': original['backing'] | {'inode': 17}}},
                       {'payload': payload | {'status': 'FAIL'}}, {'payload': payload | {'files': corrupt}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_before_reboot(before | change, self.mounted)
