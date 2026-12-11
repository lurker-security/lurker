import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites import netbsd_plain_ffs as backing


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
