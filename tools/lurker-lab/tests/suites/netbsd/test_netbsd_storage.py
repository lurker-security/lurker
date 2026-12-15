from pathlib import Path
import platform
import tempfile
import unittest

from lurker_lab.suites.netbsd.netbsd_storage import observe, parse_modules, parse_mounts


class NetbsdStorageParserControls(unittest.TestCase):
    def test_native_mounts_are_sorted_and_keep_source_type_and_flags(self):
        value = parse_mounts('/dev/dk1 on / type ffs (log, local)\nptyfs on /dev/pts type ptyfs (local)\n')
        self.assertEqual(value[0], {'source': '/dev/dk1', 'target': '/', 'type': 'ffs', 'flags': ['local', 'log']})
        for text in ('', 'tmpfs on /tmp type tmpfs (local)\n', '/dev/dk1 on / type ffs (local)\n/dev/dk2 on / type ffs (local)\n',
                     '/dev/dk1 on / type ffs (local, local)\n', 'unrecognized mount row'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_mounts(text)

    def test_module_comparison_excludes_live_reference_counters_but_keeps_configuration(self):
        header = 'NAME CLASS SOURCE FLAG REFS SIZE REQUIRES\n'
        first = header+'cgd driver builtin - 0 - blowfish,des\nvnd driver builtin - 0 - -\n'
        second = first.replace('builtin - 0', 'builtin - 4')
        self.assertEqual(parse_modules(first), parse_modules(second))
        self.assertEqual(parse_modules(first)[0]['requires'], ['blowfish', 'des'])
        self.assertEqual(parse_modules(first), parse_modules(first.replace('blowfish,des', 'blowfish,des,')))
        for text in (header, first+'vnd driver builtin - 1 - -\n', first.replace('builtin', 'unknown'),
                     first.replace('blowfish,des', 'des,des'), first.replace('blowfish,des', 'des,,blowfish'), first.replace('REFS', 'UNKNOWN')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_modules(text)

    def test_other_host_or_user_selected_sudo_is_rejected_before_any_query(self):
        with self.assertRaises(ValueError):
            observe('/user/selected/sudo', '/must-not-be-created')


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD mount, CGD, vnode and module observations are required')
class NativeNetbsdStorageControls(unittest.TestCase):
    def test_two_readonly_native_snapshots_compare_equal_without_configuring_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = observe('/usr/pkg/bin/sudo', root/'first')
            second = observe('/usr/pkg/bin/sudo', root/'second')
            self.assertEqual(first, second)
            self.assertTrue(first['valid'])
            self.assertTrue(first['vnodes'])
            self.assertTrue(first['cgd'])
