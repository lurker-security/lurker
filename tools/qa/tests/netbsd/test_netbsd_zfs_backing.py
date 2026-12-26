import unittest
from unittest.mock import Mock

from lurker_lab.suites.netbsd.netbsd_zfs_backing import enable_cgd_zfs
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class NetBSDZFSBackingTests(unittest.TestCase):
    def test_cgd_requests_zfs_and_blocks_if_the_module_is_unavailable(self):
        identity = Mock(system='NetBSD', sudo='/usr/pkg/bin/sudo')
        case = Mock(recipe=storage_case_recipe('netbsd', 'V01', filesystem='zfs', backend='cgd'), retained=[])
        case.operation.return_value = dict(status='completed', exit=0)
        enable_cgd_zfs(case, identity, {})
        name, argv = case.operation.call_args.args[:2]
        self.assertEqual(name, 'enable-netbsd-zfs')
        self.assertEqual(argv[:-1], [identity.sudo, '-n', '/bin/sh', '-ec'])
        self.assertLess(argv[-1].index('/sbin/modstat'), argv[-1].index('/sbin/modload zfs'))
        case.block.assert_not_called()
        case.operation.return_value['exit'] = 1
        enable_cgd_zfs(case, identity, {})
        case.block.assert_called_once_with('setup', {'capability': 'netbsd.zfs-module'})
        case.check.assert_not_called()

    def test_other_cgd_filesystems_cannot_load_zfs(self):
        case = Mock(recipe=storage_case_recipe('netbsd', 'V01', filesystem='fat32', backend='cgd'))
        with self.assertRaises(ValueError):
            enable_cgd_zfs(case, Mock(system='NetBSD'), {})
        case.operation.assert_not_called()
