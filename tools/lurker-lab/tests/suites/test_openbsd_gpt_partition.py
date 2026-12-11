import subprocess
import sys
import unittest

from lurker_lab.suites.openbsd_gpt_partition import (administrator_openbsd_gpt_partition_source,
                                                     openbsd_gpt_disklabel, openbsd_gpt_extent)


DATA_UUID = '10203040-5060-4708-8090-a0b0c0d0e0f0'
SYSTEM_UUID = '11003344-5566-4788-89aa-bbccddeeff00'
GPT = f'''Disk: sd3\tUsable LBA: 34 to 2097118 [2097152 Sectors]
GUID: 01234567-89ab-4cde-8123-456789abcdef
   0: OpenBSD                              [          64:       131008 ]
      {SYSTEM_UUID} Reserved for disklabel
   1: Microsoft basic data                 [      131072:      1945600 ]
      {DATA_UUID} Disposable test partition
'''
LABEL = '''# /dev/rsd3c:
duid: 1234567890abcdef
boundstart: 64
  c:          2097152                0  unused
  i:          1945600           131072   MSDOS
'''


def listing(primary=GPT, secondary=GPT):
    return f'Primary GPT:\n{primary}\nSecondary GPT:\n{secondary}\nMBR:\n'


class OpenBSDGPTPartitionTests(unittest.TestCase):
    def test_both_gpt_copies_must_identify_the_assigned_basic_data_extent(self):
        extent = openbsd_gpt_extent(listing(), 'sd3', 2097152, DATA_UUID)
        self.assertEqual((extent['offset'], extent['sectors']), (131072, 1945600))
        overlapping = GPT.replace('131072:', '131071:')
        for record, uuid in ((listing(GPT, overlapping), DATA_UUID), (listing(overlapping, overlapping), DATA_UUID),
                             (listing(), SYSTEM_UUID), (listing(), GPT.split('GUID: ')[1].splitlines()[0])):
            with self.subTest(uuid=uuid), self.assertRaises(ValueError):
                openbsd_gpt_extent(record, 'sd3', 2097152, uuid)

    def test_disklabel_cannot_map_the_data_extent_to_the_whole_disk_or_an_overlap(self):
        extent = openbsd_gpt_extent(listing(), 'sd3', 2097152, DATA_UUID)
        duid = '1234567890abcdef'
        self.assertEqual(openbsd_gpt_disklabel(LABEL, extent, duid), 'i')
        for label in (LABEL.replace('  i:', '  c:'), LABEL.replace('boundstart: 64', 'boundstart: 131072'),
                      LABEL + '  j: 512 131072 MSDOS\n', LABEL.replace('MSDOS', 'unused')):
            with self.assertRaises(ValueError):
                openbsd_gpt_disklabel(label, extent, duid)

    def test_isolated_authority_refuses_a_request_without_an_assignment(self):
        source = administrator_openbsd_gpt_partition_source()
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source], input=b'{}',
                                capture_output=True, timeout=5, check=False)
        self.assertEqual((result.returncode, result.stderr), (1, b''))
        self.assertIn(b'GPT partition observation request is invalid', result.stdout)
