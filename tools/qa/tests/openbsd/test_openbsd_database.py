import hashlib
import unittest

from lurker_lab.suites.openbsd.openbsd_database import inspect_database
from openbsd import test_openbsd_metadata as fixtures


class OpenbsdDatabaseControls(unittest.TestCase):
    def setUp(self):
        plist, files, _, dependencies, wantlibs, sizes, description = fixtures.metadata()
        self.transaction = 'a'*32
        url = ('@url file:/srv/build/lurker/protected/openbsd-candidates/'+self.transaction+'/lurker-0.1.0.tgz\n').encode()
        first, rest = plist.split(b'\n', 1)
        self.controls = {'+CONTENTS': first+b'\n'+url+rest, '+DESC': description,
                         '+REQUIRING': ''.join(record[1]+'\n' for record in dependencies.values()).encode()}
        self.audited = {'valid': True, 'scripts_absent': True, 'files': files, 'version': '0.1.0', 'architecture': 'amd64',
                        'dependencies': dependencies, 'wantlibs': wantlibs, 'sizes': sizes,
                        'control_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in
                                          (('+CONTENTS', plist), ('+DESC', description))}}

    def test_native_url_and_dependency_records_preserve_exact_sealed_removal_scope(self):
        value = inspect_database(self.controls | {'+REQUIRED_BY': b''}, self.audited, self.transaction)
        self.assertTrue(value['valid'])
        self.assertEqual(value['plist']['files'], sorted(self.audited['files']))
        self.assertEqual(value['dependent_packages'], [])

    def test_scripts_extra_controls_and_missing_required_controls_are_rejected(self):
        for name in ('+INSTALL', '+DEINSTALL', '+DISPLAY', '+UNPLANNED'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_database(self.controls | {name: b'/bin/false'}, self.audited, self.transaction)
        for name in self.controls:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                inspect_database({key: value for key, value in self.controls.items() if key != name}, self.audited, self.transaction)

    def test_dependency_drift_dependents_and_source_url_changes_refuse_removal(self):
        for controls in (self.controls | {'+REQUIRING': b'other-1.0\n'}, self.controls | {'+REQUIRED_BY': b'consumer-1.0\n'},
                         self.controls | {'+CONTENTS': self.controls['+CONTENTS'].replace(b'file:', b'https:')},
                         self.controls | {'+CONTENTS': self.controls['+CONTENTS']+b'@url file:/other\n'}):
            with self.subTest(controls=controls.keys()), self.assertRaises(ValueError):
                inspect_database(controls, self.audited, self.transaction)
        with self.assertRaises(ValueError):
            inspect_database(self.controls, self.audited, 'b'*32)

    def test_changed_hash_cannot_admit_a_new_executable_packing_list_directive(self):
        controls = self.controls | {'+CONTENTS': self.controls['+CONTENTS']+b'@unexec /bin/false\n'}
        normalized = b''.join(line for line in controls['+CONTENTS'].splitlines(keepends=True) if not line.startswith(b'@url '))
        audited = self.audited | {'control_sha256': self.audited['control_sha256'] | {'+CONTENTS': hashlib.sha256(normalized).hexdigest()}}
        with self.assertRaisesRegex(ValueError, 'executable directives'):
            inspect_database(controls, audited, self.transaction)

    def test_disabled_audit_and_changed_description_cannot_authorize_removal(self):
        with self.assertRaises(ValueError):
            inspect_database(self.controls, self.audited | {'scripts_absent': False}, self.transaction)
        with self.assertRaises(ValueError):
            inspect_database(self.controls | {'+DESC': self.controls['+DESC']+b'changed'}, self.audited, self.transaction)
