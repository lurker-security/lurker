import hashlib
import unittest

from lurker_lab.suites.netbsd.netbsd_database import inspect_database
from netbsd import test_netbsd_package as fixtures


class NetbsdDatabaseControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NetbsdArchiveControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.controls = self.fixture.controls()
        actual = self.fixture.inspect(self.fixture.archive())
        self.audited = {'valid': True, 'scripts_absent': True, 'control_sha256': actual['control_sha256'], 'files': actual['files'],
                        'native_md5': actual['native_md5'], 'version': '0.1.0', 'release': '11.1', 'architecture': 'x86_64',
                        'pkgtools_version': '20260227', 'dependencies': ['sudo-1.9.17p1']}

    def test_native_removal_scope_matches_all_sealed_controls_and_payload_checksums(self):
        value = inspect_database(self.controls, self.audited)
        self.assertTrue(value['valid'])
        self.assertEqual(value['name'], 'lurker-0.1.0')
        self.assertTrue(value['scripts_absent'])
        self.assertEqual(value['plist']['files'], sorted(self.fixture.files))

    def test_optional_native_manual_selection_and_empty_required_by_are_bounded_data(self):
        value = inspect_database(self.controls | {'+INSTALLED_INFO': b'automatic=no\n', '+REQUIRED_BY': b''}, self.audited)
        self.assertEqual(value['dependent_packages'], [])
        self.assertEqual(set(value['control_sha256']), set(self.controls) | {'+INSTALLED_INFO', '+REQUIRED_BY'})

    def test_scripts_extra_metadata_or_missing_controls_cannot_be_removed(self):
        for name in ('+INSTALL', '+DEINSTALL', '+DISPLAY', '+PRESERVE', '+UNPLANNED'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_database(self.controls | {name: b'unapproved installation metadata'}, self.audited)
        for name in self.controls:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                inspect_database({key: data for key, data in self.controls.items() if key != name}, self.audited)

    def test_other_package_dependencies_or_changed_manual_selection_refuse_removal(self):
        for name, data in (('+REQUIRED_BY', b'consumer-1.0\n'), ('+INSTALLED_INFO', b'automatic=yes\n'),
                           ('+INSTALLED_INFO', b'automatic=no\nother=command\n')):
            with self.subTest(name=name, data=data), self.assertRaises(ValueError):
                inspect_database(self.controls | {name: data}, self.audited)

    def test_changed_control_bytes_or_disabled_archive_audit_cannot_authorize_removal(self):
        for name in self.controls:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_database(self.controls | {name: self.controls[name]+b'changed'}, self.audited)
        with self.assertRaises(ValueError):
            inspect_database(self.controls, self.audited | {'scripts_absent': False})

    def test_a_modified_packing_list_cannot_hide_executable_removal_instructions(self):
        controls = self.controls | {'+CONTENTS': self.controls['+CONTENTS']+b'@unexec /bin/false\n'}
        audited = self.audited | {'control_sha256': self.audited['control_sha256'] | {
            '+CONTENTS': hashlib.sha256(controls['+CONTENTS']).hexdigest()}}
        with self.assertRaisesRegex(ValueError, 'executable directives'):
            inspect_database(controls, audited)
