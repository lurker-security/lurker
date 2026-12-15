import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd.openbsd_crypto_release import openbsd_crypto_released


class OpenBSDCryptoReleaseTests(unittest.TestCase):
    def setUp(self):
        self.claim = {'source_parent': '/private/source', 'image': '/private/source/image',
                      'mountpoint': '/private/mnt', 'source': {'device': 4, 'inode': 830}}
        self.chain = {'crypto': {'disk': 'sd1'}, 'vnode': {'unit': 'vnd0'}}
        module = 'lurker_lab.suites.openbsd.openbsd_crypto_release.'
        self.enterContext(patch(module + 'root_path'))
        self.nodes = self.enterContext(patch(module + 'vnode_nodes', return_value=(['vnd0', 'vnd1'], [])))
        self.backing = self.enterContext(patch(module + 'vnode_backing_identity',
                                               return_value={'source_device': 4, 'source_inode': 840}))
        self.processes = self.enterContext(patch(module + 'bsd_active_references', return_value={
            'processes': [], 'observed_processes': 29}))
        self.rows = {('/sbin/mount',): '/dev/sd0a on / type ffs (local)\n',
                     ('/sbin/sysctl', '-n', 'hw.disknames'): 'sd0:1122334455667788\n',
                     ('/sbin/vnconfig', '-l', 'vnd0'): 'vnd0: not in use\n',
                     ('/sbin/vnconfig', '-l', 'vnd1'): 'vnd1: covering different file\n'}

    def query(self, argv):
        return {'exit': 0, 'stderr': '', 'stdout': self.rows[tuple(argv)]}

    def test_release_checks_original_mount_disk_vnodes_and_processes(self):
        result = openbsd_crypto_released(self.claim, self.chain, self.query)
        self.assertEqual(result, {'kernel_vnodes': 0, 'kernel_softraid': 0, 'process_references': 0,
                                  'vnode_units_examined': ['vnd0', 'vnd1'], 'observed_processes': 29})
        self.processes.assert_called_once_with(['/private/source', '/private/mnt', '/private/source/image'],
                                               self.query, 'OpenBSD', product_wide=False)

    def test_live_mount_disk_original_vnode_or_aliased_backing_blocks_retirement(self):
        for command, row, message in (
            (('/sbin/mount',), '/dev/sd1a on /private/mnt type ffs (local)\n', 'fixture mount'),
            (('/sbin/sysctl', '-n', 'hw.disknames'), 'sd0:1122334455667788,sd1:8877665544332211\n', 'CRYPTO disk'),
            (('/sbin/vnconfig', '-l', 'vnd0'), 'vnd0: covering original file\n', 'vnode unit'),
        ):
            with self.subTest(message=message), patch.dict(self.rows, {command: self.rows[command] + row if message == 'fixture mount' else row}):
                with self.assertRaisesRegex(ValueError, message):
                    openbsd_crypto_released(self.claim, self.chain, self.query)
        self.backing.return_value = {'source_device': 4, 'source_inode': 830}
        with self.assertRaisesRegex(ValueError, 'original container'):
            openbsd_crypto_released(self.claim, None, self.query)
        self.processes.assert_not_called()

    def test_process_reference_or_changed_device_inventory_blocks_retirement(self):
        self.processes.return_value = {'processes': [17], 'observed_processes': 29}
        with self.assertRaisesRegex(ValueError, 'processes still reference'):
            openbsd_crypto_released(self.claim, self.chain, self.query)
        self.processes.return_value = {'processes': [], 'observed_processes': 29}
        self.nodes.side_effect = [(['vnd0', 'vnd1'], []), (['vnd0', 'vnd1', 'vnd2'], [])]
        with self.assertRaisesRegex(ValueError, 'inventory changed'):
            openbsd_crypto_released(self.claim, self.chain, self.query)

    def test_missing_original_vnode_node_does_not_prove_release(self):
        self.nodes.return_value = (['vnd1'], [])
        with self.assertRaisesRegex(ValueError, 'original vnode unit cannot be observed'):
            openbsd_crypto_released(self.claim, self.chain, self.query)

    def test_exchange_device_references_use_the_native_device_probe(self):
        chain = self.chain | {'writer_pid': 37}
        command = ('/usr/bin/fstat', '/dev/sd1a', '/dev/rsd1a')
        header = 'USER CMD PID FD MOUNT INUM MODE R/W SZ|DV NAME\n'
        self.rows[command] = header
        self.assertEqual(openbsd_crypto_released(self.claim, chain, self.query)['process_references'], 0)
        self.processes.assert_called_once_with(['/private/source', '/private/mnt', '/private/source/image'],
                                               self.query, 'OpenBSD', product_wide=False)
        self.rows[command] += 'root ntfs-3g 37 9 / 45 brw-r----- rw sd1a /dev/sd1a\n'
        with self.assertRaisesRegex(ValueError, 'closed exchange device'):
            openbsd_crypto_released(self.claim, chain, self.query)
