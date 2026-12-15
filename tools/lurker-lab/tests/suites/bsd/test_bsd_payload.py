from copy import deepcopy
import unittest

from lurker_lab.common.formats.bsd_payload import validate_bsd_files
from packages.test_pkg_package import expected_payload


class BsdPayloadControls(unittest.TestCase):
    def files(self, prefix='usr/pkg/'):
        _, files = expected_payload()
        return {prefix + name.removeprefix('usr/local/'): record for name, record in files.items()}

    def test_both_native_prefixes_admit_complete_product_and_private_runtime_inventories(self):
        for prefix in ('usr/local/', 'usr/pkg/'):
            with self.subTest(prefix=prefix):
                files = self.files(prefix)
                self.assertEqual(validate_bsd_files(files, prefix), files)

    def test_foreign_prefix_traversal_and_unrelated_native_paths_are_rejected(self):
        files = self.files()
        for name in ('usr/local/bin/lurker', 'usr/pkg/bin/unrelated', 'usr/pkg/libexec/lurker-other/file',
                     'usr/pkg/share/lurker/../../etc/config', '/usr/pkg/share/lurker/file'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_bsd_files({**files, name: {'sha256': 'a'*64, 'executable': False}}, 'usr/pkg/')
        with self.assertRaises(ValueError):
            validate_bsd_files(files, 'usr/foreign/')

    def test_product_links_executable_manifests_and_nonboolean_modes_are_not_admitted(self):
        files = self.files()
        for name, value in (('usr/pkg/bin/lurker', {'symlink': 'foreign'}),
                            ('usr/pkg/share/lurker/manifest.json', {'sha256': 'a'*64, 'executable': True}),
                            ('usr/pkg/bin/lurker-helper', {'sha256': 'a'*64, 'executable': 1})):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_bsd_files({**files, name: value}, 'usr/pkg/')
        missing = deepcopy(files)
        missing.pop('usr/pkg/bin/lurker-desktop')
        with self.assertRaises(ValueError):
            validate_bsd_files(missing, 'usr/pkg/')
