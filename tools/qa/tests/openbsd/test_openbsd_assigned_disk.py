import subprocess
import sys
import unittest
from unittest.mock import Mock, call

from lurker_lab.suites.openbsd.openbsd_assigned_disk import (administrator_openbsd_whole_disk_source, inspect_openbsd_whole_disk,
                                                    openbsd_whole_disklabel, scsi_capacity, scsi_serial)
from lurker_lab.suites.openbsd.openbsd_crypto_disk import administrator_openbsd_crypto_disk_source, physical_crypto_disk
from lurker_lab.suites.openbsd.openbsd_crypto_disk_case import openbsd_disk_preserved


class OpenBSDAssignedDiskTests(unittest.TestCase):
    def test_scsi_serial_and_capacity_require_exact_native_records(self):
        packet = (b'\0\x80\0\x04DISK').ljust(255, b'\0')
        self.assertEqual(scsi_serial(packet), 'DISK')
        for bad in (packet[:8], packet.replace(b'\x80', b'\x83'), packet[:-1] + b'X', bytes(255)):
            with self.subTest(bad=bad[:12]), self.assertRaises(ValueError):
                scsi_serial(bad)
        self.assertEqual(scsi_capacity(bytes.fromhex('001fffff00000200')), (1024**3, 512))
        large = (('00000001ffffffff' + '00001000').ljust(64, '0'))
        self.assertEqual(scsi_capacity(bytes.fromhex(large)), (2**45, 4096))

    def test_only_the_raw_whole_disk_partition_can_supply_geometry(self):
        label = ('# /dev/rsd2c:\ntype: SCSI\nduid: 0123456789abcdef\nbytes/sector: 512\n'
                 'total sectors: 2097152\n  c: 2097152 0 unused\n')
        self.assertEqual(openbsd_whole_disklabel(label, 'sd2', 1024**3, 512), '0123456789abcdef')
        for bad in (label.replace('sd2c', 'sd2a'), label.replace('2097152 0', '2097151 1'),
                    label + '  c: 2097152 0 unused\n'):
            with self.assertRaises(ValueError):
                openbsd_whole_disklabel(bad, 'sd2', 1024**3, 512)

    def test_a_vnode_and_its_softraid_volume_cannot_supply_an_assigned_scsi_disk(self):
        assignment = dict(kind='guest-disk', serial='assigned', transport='scsi', bytes=536870912)
        query = Mock(side_effect=[
            'vnd0:0123456789abcdef,sd1:fedcba9876543210\n',
            'Volume Status Size Device\nsoftraid0 0 Online 536600576 sd1 CRYPTO\n'
            '0 Online 536600576 0:0.0 noencl <vnd0a>\n',
        ])
        with self.assertRaisesRegex(ValueError, 'exact SCSI serial'):
            inspect_openbsd_whole_disk(assignment | {'transport': 'vnd'}, query=query)
        query.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'assigned SCSI serial'):
            inspect_openbsd_whole_disk(assignment, query=query)
        self.assertEqual(query.call_args_list, [call(['/sbin/sysctl', '-n', 'hw.disknames']),
                                                call(['/sbin/bioctl', '-i', 'softraid0'])])

    def test_isolated_authority_refuses_an_unassigned_request(self):
        program = administrator_openbsd_whole_disk_source()
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                capture_output=True, check=False, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
        self.assertIn(b'whole-disk observation request is invalid', result.stdout)

    def test_physical_crypto_mount_requires_exactly_the_assigned_online_member(self):
        header = 'Volume Status Size Device\n'
        assigned = 'softraid0 1 Online 1073471488 sd4 CRYPTO\n 0 Online 1073471488 0:0.0 noencl <sd2a>\n'
        foreign = 'softraid0 0 Online 1073471488 sd3 CRYPTO\n 0 Online 1073471488 0:0.0 noencl <vnd1a>\n'
        self.assertEqual(physical_crypto_disk(header + foreign + assigned, 'sd2'),
                         {'disk': 'sd4', 'member': 'sd2', 'volume_bytes': 1073471488, 'member_bytes': 1073471488})
        for bad in (foreign, assigned.replace('Online', 'Offline'), assigned + assigned.replace('sd4', 'sd5')):
            with self.subTest(listing=bad), self.assertRaises(ValueError):
                physical_crypto_disk(header + bad, 'sd2')
        for kind in ('ufs1', 'ufs2', 'ntfs', 'exfat'):
            compile(administrator_openbsd_crypto_disk_source(kind), f'OpenBSD physical CRYPTO {kind}', 'exec')

    def test_only_initialization_can_establish_a_new_disklabel_duid(self):
        disk = {'source': '/dev/sd2c', 'duid': None, 'serial': 'assigned'}
        created = disk | {'duid': '123456789abcdef0'}
        self.assertTrue(openbsd_disk_preserved(disk, created, initialize=True))
        self.assertFalse(openbsd_disk_preserved(disk, created))
        self.assertFalse(openbsd_disk_preserved(created, disk, initialize=True))
        self.assertFalse(openbsd_disk_preserved(disk, created | {'source': '/dev/sd3c'}, initialize=True))
