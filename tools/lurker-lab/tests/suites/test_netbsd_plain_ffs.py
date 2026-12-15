import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd import netbsd_plain_ffs as backing


class PlainNetBSDBackingControls(unittest.TestCase):
    def test_generated_authority_refuses_invalid_requests_in_isolation(self):
        for filesystem in backing.NETBSD_PLAIN_BACKINGS:
            source = backing.administrator_netbsd_plain_ffs_source(filesystem)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=b'{}',
                                    capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)['status'], 'refused')
            self.assertFalse(result.stderr)

    def test_ntfs_requires_the_original_writable_perfuse_mount(self):
        claim = {'unit': 'vnd0', 'mountpoint': '/work/backing', 'filesystem': 'ntfs'}
        native = ('/dev/dk1 on / type ffs (local)\n'
                  '/dev/vnd0d on /work/backing type puffs|perfuse|fuseblk (nodev, nosuid)\n')
        self.assertEqual(backing.plain_ffs_mount(claim, native), {
            'source': '/dev/vnd0d', 'target': '/work/backing', 'type': 'puffs|perfuse|fuseblk',
            'flags': ['nodev', 'nosuid'],
        })
        for wrong in (native.replace('vnd0d', 'vnd1d'), native.replace('puffs|perfuse|fuseblk', 'ffs'),
                      native.replace('nodev, nosuid', 'read-only')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'assigned writable vnode'):
                backing.plain_ffs_mount(claim, wrong)

    def test_ext4_mount_identifies_vnode_by_type_when_puffs_is_the_source(self):
        claim = {'unit': 'vnd0', 'mountpoint': '/work/backing', 'filesystem': 'ext4'}
        root = '/dev/dk1 on / type ffs (local)\n'
        other = '/dev/puffs on /other type puffs|/dev/vnd1d (nodev, nosuid)\n'
        native = '/dev/puffs on /work/backing type puffs|/dev/vnd0d (nodev, nosuid)\n'
        self.assertEqual(backing.plain_ffs_mount(claim, root + other + native), {
            'source': '/dev/puffs', 'target': '/work/backing', 'type': 'puffs|/dev/vnd0d',
            'flags': ['nodev', 'nosuid'],
        })
        for wrong in (native.replace('vnd0d', 'vnd1d'), native.replace('nodev, nosuid', 'read-only'),
                      native + native.replace('/work/backing', '/alternate')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'assigned writable vnode'):
                backing.plain_ffs_mount(claim, root + other + wrong)

    def test_ntfs_socket_limit_refuses_before_allocating_the_image(self):
        owner = {'uid': 1001}
        request = {'schema': 1, 'lock': owner, 'transaction': '4' * 32, 'action': 'prepare'}
        status = SimpleNamespace(returncode=0, stdout=b'262144\n', stderr=b'')
        with (patch.object(backing.platform, 'system', return_value='NetBSD'),
              patch.object(backing.platform, 'machine', return_value='amd64'),
              patch.object(backing, 'guard_owner', return_value=owner),
              patch.object(backing, 'root_path', return_value='/sbin/sysctl'),
              patch.object(backing.subprocess, 'run', return_value=status),
              patch.object(backing, 'root_directory') as allocate,
              self.assertRaisesRegex(ValueError, 'host socket buffer limit')):
            backing.netbsd_plain_ffs_operation(request, filesystem='ntfs')
        allocate.assert_not_called()

    def test_hammer2_mount_requires_the_original_writable_data_filesystem(self):
        claim = {'unit': 'vnd0', 'mountpoint': '/work/backing', 'filesystem': 'hammer2'}
        root = '/dev/dk1 on / type ffs (local)\n'
        other = '/dev/vnd1d@DATA on /other type hammer2 (local)\n'
        native = '/dev/vnd0d@DATA on /work/backing type hammer2 (local)\n'
        self.assertEqual(backing.plain_ffs_mount(claim, root + other + native), {
            'source': '/dev/vnd0d@DATA', 'target': '/work/backing', 'type': 'hammer2', 'flags': ['local'],
        })
        for wrong in (native.replace('vnd0d', 'vnd2d'), native.replace('@DATA', '@OTHER'),
                      native.replace('(local)', '(local, read-only)'),
                      native + native.replace('@DATA on /work/backing', '@OTHER on /alternate')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'assigned writable vnode'):
                backing.plain_ffs_mount(claim, root + other + wrong)

    def test_hammer2_checks_capacity_before_allocating_a_vnode_file(self):
        owner = {'uid': 1001}
        request = {'schema': 1, 'lock': owner, 'transaction': '4' * 32, 'action': 'prepare'}
        capacity = SimpleNamespace(f_bavail=200000, f_frsize=4096)
        with (patch.object(backing.platform, 'system', return_value='NetBSD'),
              patch.object(backing.platform, 'machine', return_value='amd64'),
              patch.object(backing, 'guard_owner', return_value=owner),
              patch.object(backing.os, 'statvfs', return_value=capacity),
              patch.object(backing, 'root_directory') as allocate):
            result = backing.netbsd_plain_ffs_operation(request, filesystem='hammer2')
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['required_bytes'], 1024**3)
        self.assertEqual(result['available_bytes'], capacity.f_bavail * capacity.f_frsize)
        allocate.assert_not_called()

    def test_zfs_requires_the_original_pool_and_writable_mount(self):
        claim = {'unit': 'vnd0', 'mountpoint': '/work/backing', 'filesystem': 'zfs', 'transaction': '4' * 32}
        pool = 'lurker_qa_' + claim['transaction']
        root = '/dev/dk1 on / type ffs (local)\n'
        native = f'{pool} on /work/backing type zfs (local)\n'
        self.assertEqual(backing.plain_ffs_mount(claim, root + native), {
            'source': pool, 'target': '/work/backing', 'type': 'zfs', 'flags': ['local'],
        })
        for wrong in (native.replace(pool, 'other'), native.replace('(local)', '(local, read-only)'),
                      native + native.replace('/work/backing', '/alternate')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'assigned writable vnode'):
                backing.plain_ffs_mount(claim, root + wrong)

    def test_zfs_inventory_accepts_only_native_empty_or_named_results(self):
        self.assertEqual(backing.netbsd_zfs_pool_names(lambda argv: 'no pools available\n'), set())
        self.assertEqual(backing.netbsd_zfs_pool_names(lambda argv: 'NAME\nrpool\n'), {'rpool'})
        for wrong in ('', 'NAME\n', 'NAME\nrpool\nrpool\n', 'NAME\n/other\n'):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                backing.netbsd_zfs_pool_names(lambda argv: wrong)

    def test_zfs_identity_checks_the_exact_vdev_and_its_bounds(self):
        pool = 'lurker_qa_' + '4' * 32
        nodes = ('vnd0d', '/dev/vnd0d')
        for leaf in (*nodes, 'vnd1d'):
            with self.subTest(leaf=leaf):
                status = (f'  pool: {pool}\n state: ONLINE\n  scan: none requested\nconfig:\n\n'
                          f'        NAME STATE READ WRITE CKSUM\n        {pool} ONLINE 0 0 0\n'
                          f'          {leaf} ONLINE 0 0 0\n\nerrors: No known data errors\n')
                native = {'list': { '/sbin/zpool': f'{pool}\t123\t4096\tONLINE\n',
                                    '/sbin/zfs': f'{pool}\t456\tlegacy\tyes\n'},
                          'status': {'/sbin/zpool': status}, 'get': {'/sbin/zpool': 'none\n'}}

                def output(argv):
                    return native[argv[1]][argv[0]]

                if leaf in nodes:
                    facts = backing.netbsd_zfs_identity(pool, 4096, nodes, output, mounted=True)
                    self.assertEqual((facts['pool_guid'], facts['dataset_guid'], facts['vdev']), ('123', '456', leaf))
                    with self.assertRaisesRegex(ValueError, 'original extent'):
                        backing.netbsd_zfs_identity(pool, 4095, nodes, output, mounted=True)
                else:
                    with self.assertRaisesRegex(ValueError, 'original vdev'):
                        backing.netbsd_zfs_identity(pool, 4096, nodes, output, mounted=True)
