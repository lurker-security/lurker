import unittest

from lurker_lab.suites.bsd_mounts import parse_native_mounts


class BsdMountInventoryControls(unittest.TestCase):
    def test_both_native_formats_keep_sources_targets_types_and_flag_sets(self):
        for system in ('OpenBSD', 'NetBSD'):
            with self.subTest(system=system):
                value = parse_native_mounts('/dev/sd0a on / type ffs (wxallowed, local)\n', system)
                self.assertEqual(value, [{'source': '/dev/sd0a', 'target': '/', 'type': 'ffs', 'flags': ['local', 'wxallowed']}])

    def test_unknown_format_ambiguous_rows_and_duplicate_mounts_are_not_empty_state(self):
        with self.assertRaises(ValueError):
            parse_native_mounts('/dev/sd0a on / type ffs (local)\n', 'Linux')
        for content in ('', 'unrecognized\n', '/dev/sd0a on / type ffs (local, local)\n',
                        '/dev/sd0a on / type ffs (local)\n/dev/sd1a on / type ffs (local)\n'):
            with self.subTest(content=content), self.assertRaises(ValueError):
                parse_native_mounts(content, 'OpenBSD')
