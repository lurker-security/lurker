import subprocess
import sys
import unittest

from lurker_lab.suites.openbsd_assigned_disk import (administrator_openbsd_whole_disk_source, openbsd_whole_disklabel,
                                                    scsi_capacity, scsi_serial)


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

    def test_isolated_authority_refuses_an_unassigned_request(self):
        program = administrator_openbsd_whole_disk_source()
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                capture_output=True, check=False, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
        self.assertIn(b'whole-disk observation request is invalid', result.stdout)
