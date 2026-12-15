import unittest

from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool


POOL = 'lurker_qa_vault'
LISTING = f'{POOL}\t569247267942692322\t503316480\tONLINE\n'
DATASETS = f'{POOL}\t15493270259202558381\tlegacy\tyes\n'
STATUS = f'''  pool: {POOL}
 state: ONLINE
config:

        NAME              STATE     READ WRITE CKSUM
        {POOL}  ONLINE       0     0     0
          /dev/dm-0       ONLINE       0     0     0

errors: No known data errors
'''


class LinuxZfsIdentityTests(unittest.TestCase):
    def test_returns_the_pool_and_dataset_guid_and_only_native_block_leaf(self):
        self.assertEqual(decode_zfs_pool(POOL, 536870912, LISTING, STATUS, DATASETS), {
            'filesystem': 'zfs', 'pool_guid': '569247267942692322', 'dataset_guid': '15493270259202558381',
            'filesystem_bytes': 503316480, 'vdev': '/dev/dm-0',
        })

    def test_refuses_unhealthy_pools_additional_devices_or_datasets_and_wrong_extents(self):
        for status in (STATUS.replace('/dev/dm-0', 'mirror-0'), STATUS.replace('0     0     0', '0     1     0'),
                       STATUS.replace('errors:', '        /dev/dm-1 ONLINE 0 0 0\nerrors:')):
            with self.subTest(status=status), self.assertRaises(ValueError):
                decode_zfs_pool(POOL, 536870912, LISTING, status, DATASETS)
        for datasets in (DATASETS * 2, DATASETS.replace('legacy', '/different'), DATASETS.replace('yes', 'no')):
            with self.subTest(datasets=datasets), self.assertRaises(ValueError):
                decode_zfs_pool(POOL, 536870912, LISTING, STATUS, datasets)
        with self.assertRaises(ValueError):
            decode_zfs_pool(POOL, 503316479, LISTING, STATUS, DATASETS)

    def test_plain_file_vdev_and_unmounted_dataset_require_the_exact_original_path(self):
        image = '/var/db/lurker-lab/plain-zfs/fixture/backing.img'
        status = STATUS.replace('/dev/dm-0', image)
        datasets = DATASETS.replace('yes', 'no')
        result = decode_zfs_pool(POOL, 536870912, LISTING, status, datasets, file_vdev=image, mounted=False)
        self.assertEqual(result['vdev'], image)
        with self.assertRaises(ValueError):
            decode_zfs_pool(POOL, 536870912, LISTING, status, datasets, file_vdev=image + '.foreign', mounted=False)
        with self.assertRaises(ValueError):
            decode_zfs_pool(POOL, 536870912, LISTING, status, datasets, file_vdev=image)
