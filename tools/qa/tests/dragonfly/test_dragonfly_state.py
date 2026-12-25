from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.dragonfly.dragonfly_state import observe

from lurker_lab.suites.dragonfly.dragonfly_state import mapper_state, parse_disks, parse_modules


MODULES = '''Id Refs Address                Size Name
 1    6 0xffffffff80200000  1b7b918 kernel (/boot/kernel/kernel)
\tContains modules:
\t\tId Name
\t\t164 vn
 4    1 0xffffffff82600000    a4000 fuse.ko (/boot/kernel/fuse.ko)
\tContains modules:
\t\tId Name
\t\t325 fuse
'''


class DragonFlyStorageParsers(unittest.TestCase):
    def test_reference_check_keeps_the_wide_file_list_in_the_private_journal(self):
        def command(journal, label, argv, *args, **kwargs):
            self.assertEqual(argv[:3], ['/usr/local/bin/sudo', '-n', '--'])
            output = ('21 /bin/sh\n' if label == 'ps' else
                      'USER CMD PID FD PATH INUM MODE SZ|DV R/W\n'
                      'user program 24 3 /private/image 4 -r-- 64 r\n'
                      'user program 25 5 /other 5 -r-- 64 r\n')
            path = journal / label
            path.mkdir()
            (path / 'native.log').write_text(output)
            (path / 'stderr.log').write_text('')
            atomic_json(path / 'result.json', dict(exit=0, log_bytes=len(output), stderr_bytes=0))

        with (TemporaryDirectory() as directory, patch('platform.system', return_value='DragonFly'),
              patch('lurker_lab.suites.dragonfly.dragonfly_state.native_command', side_effect=command)):
            result = observe('/usr/local/bin/sudo', Path(directory) / 'journal',
                             references=('/private/image', '/private/mnt'))
            self.assertEqual(result, dict(schema=1, valid=True, processes=[24], observed_processes=1, file_probes=1))

    def test_disks_and_loaded_kernel_modules_have_stable_unique_identities(self):
        self.assertEqual(parse_disks('ad0 vn3 vn1 vn0 md0\n'), ['ad0', 'md0', 'vn0', 'vn1', 'vn3'])
        active = 'mapper/lurker_luks1_63723_1796872504634138697_0 mapper/lurker_linear_63723_1796872504634138697_0 vn5 vbd0'
        self.assertEqual(parse_disks(active), sorted(active.split()))
        records = parse_modules(MODULES)
        self.assertIn({'kind': 'module', 'id': 164, 'name': 'vn'}, records)
        self.assertIn({'kind': 'image', 'id': 4, 'name': 'fuse.ko'}, records)
        self.assertEqual(records, parse_modules(MODULES.replace('1    6', '1    7')))
        for invalid in ('', 'ad0 ad0', 'ad0 /dev/vn0', 'ad0 vn-1', 'ad0 mapper/../vn0', 'ad0 mapper//vn0'):
            with self.assertRaises(ValueError):
                parse_disks(invalid)
        for invalid in ('', MODULES + 'unrecognized diagnostic\n', MODULES + '\t\t164 vn\n'):
            with self.assertRaises(ValueError):
                parse_modules(invalid)

    def test_absent_mapper_requires_both_an_absent_control_and_unloaded_driver(self):
        failure = {'exit': 1, 'stdout': 'stat failed\n',
                   'stderr': '/dev/mapper/control: open failed: No such file or directory\nFailure to communicate with kernel device-mapper driver.\nCommand failed\n'}
        modules = parse_modules(MODULES)
        self.assertEqual(mapper_state(False, modules, failure), {'available': False, 'listing': None})
        for changed in ({'kind': 'image', 'id': 5, 'name': 'dm.ko'}, {'kind': 'module', 'id': 326, 'name': 'dm'}):
            with self.assertRaises(ValueError):
                mapper_state(False, modules + [changed], failure)
        with self.assertRaises(ValueError):
            mapper_state(True, modules, failure)
        with self.assertRaises(ValueError):
            mapper_state(False, modules, {'exit': 0, 'stdout': 'inert-map (1:2)', 'stderr': ''})
        with self.assertRaises(ValueError):
            mapper_state(False, modules, failure | {'stderr': 'permission denied'})

    def test_loaded_mapper_observes_names_and_numbers_without_requesting_key_tables(self):
        listing = {'exit': 0, 'stdout': 'inert-control-map\t(1:2)\n', 'stderr': ''}
        self.assertEqual(mapper_state(True, parse_modules(MODULES), listing),
                         {'available': True, 'listing': 'inert-control-map\t(1:2)'})
