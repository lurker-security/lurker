from copy import deepcopy
import hashlib
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.gentoo_database import EMPTY_FIELDS, contents_records, inspect_database
from lurker_lab.common.formats.gentoo_metadata import DEPENDENCIES, repository_files
from lurker_lab.suites.packages.gentoo_state import installation_evidence
from packages import test_arch_package as payload_fixtures
from packages.test_gentoo_metadata import COMMIT


def registration():
    files, contents = payload_fixtures.payload()
    directories = sorted({str(parent) for name in files for parent in PurePosixPath(name).parents if str(parent) != '.'})
    repository, _ = repository_files('0.1.0', COMMIT, 'x86_64', '2.39')
    records = {name: b'' for name in EMPTY_FIELDS}
    values = {'CATEGORY': 'app-crypt', 'PF': 'lurker-0.1.0', 'EAPI': '8', 'SLOT': '0', 'repository': 'lurker-local',
              'LICENSE': 'GPL-3', 'DEFINED_PHASES': 'install postinst', 'KEYWORDS': '~amd64', 'RESTRICT': 'fetch mirror strip',
              'USE': 'abi_x86_64 amd64 elibc_glibc kernel_linux', 'IUSE_EFFECTIVE': 'abi_x86_64 amd64 elibc_glibc kernel_linux',
              'RDEPEND': ' '.join(['>=sys-libs/glibc-2.39', *DEPENDENCIES])}
    records.update({name: (value + '\n').encode() for name, value in values.items()})
    records['lurker-0.1.0.ebuild'] = repository['repository/app-crypt/lurker/lurker-0.1.0.ebuild']
    rows = ['dir /' + name for name in directories]
    for name, expected in files.items():
        if 'symlink' in expected:
            rows.append('sym /' + name + ' -> ' + expected['symlink'] + ' 1700000000')
        else:
            rows.append('obj /' + name + ' ' + 'a'*32 + ' 1700000000')
    records['CONTENTS'] = ('\n'.join(rows) + '\n').encode()
    return records, files, directories


class GentooDatabaseControls(unittest.TestCase):
    def inspect(self, records, files, directories, *, native_glibc=None):
        return inspect_database(records, files, directories, '0.1.0', COMMIT, 'x86_64', '2.39',
                                native_glibc=native_glibc)

    def test_native_data_has_exact_candidate_identity_and_removal_scope(self):
        actual = self.inspect(*registration())
        self.assertTrue(actual['removal_scope_valid'])
        self.assertEqual(actual['repository'], 'lurker-local')
        self.assertEqual(actual['contents']['usr/bin/lurker']['symlink'], '../lib/lurker/bin/lurker')

    def test_unset_optional_fields_may_be_absent_but_core_identity_and_dependencies_must_exist(self):
        records, files, directories = registration()
        native = {name: value for name, value in records.items() if name not in EMPTY_FIELDS}
        self.assertTrue(self.inspect(native, files, directories)['removal_scope_valid'])
        for name in ('RDEPEND', 'EAPI', 'DEFINED_PHASES', 'CONTENTS'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect({key: value for key, value in native.items() if key != name}, files, directories)

    def test_changed_identity_dependencies_hooks_or_saved_ebuild_are_rejected(self):
        records, files, directories = registration()
        for name, value in (('PF', b'lurker-0.2.0\n'), ('repository', b'other\n'), ('EAPI', b'9\n'),
                            ('DEFINED_PHASES', b'install\n'), ('DEFINED_PHASES', b'install postinst prerm\n'), ('INHERITED', b'unplanned\n'),
                            ('RDEPEND', records['RDEPEND'] + b' app-crypt/unrelated\n'),
                            ('lurker-0.1.0.ebuild', records['lurker-0.1.0.ebuild'] + b'pkg_postrm() { true; }\n')):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect({**records, name: value}, files, directories)

    def test_only_the_verified_portage_glibc_dependency_may_be_appended(self):
        records, files, directories = registration()
        declared = records['RDEPEND'].rstrip()
        for provider in ('>=sys-libs/glibc-2.39', '>=sys-libs/glibc-2.43-r4'):
            with self.subTest(provider=provider):
                suffix = b' ' + provider.encode() + b'\n'
                native = {**records, 'RDEPEND': declared + suffix}
                actual = self.inspect(native, files, directories, native_glibc=provider)
                self.assertEqual(actual['injected_glibc_dependency'], provider)
                self.assertTrue(self.inspect(records, files, directories, native_glibc=provider)['removal_scope_valid'])
                for changed in (declared + suffix + suffix, declared + b' >=sys-libs/glibc-9999\n',
                                declared.replace(b'sys-fs/cryptsetup ', b'') + suffix,
                                declared + b' app-crypt/unrelated' + suffix):
                    with self.assertRaisesRegex(ValueError, 'runtime dependencies'):
                        self.inspect({**records, 'RDEPEND': changed}, files, directories, native_glibc=provider)

    def test_undeclared_or_duplicate_use_flags_cannot_enter_the_native_implicit_set(self):
        records, files, directories = registration()
        for name, value in (('USE', records['USE'] + b' unplanned\n'), ('USE', b'amd64 amd64\n'),
                            ('IUSE_EFFECTIVE', b'amd64 amd64\n'), ('IUSE', b'new-feature\n'),
                            ('IUSE_EFFECTIVE', b'$(not-code)\n')):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect({**records, name: value}, files, directories)

    def test_installation_evidence_binds_selected_flags_to_the_recorded_registration(self):
        records, files, directories = registration()
        flags = records['USE']
        database = {'scope': self.inspect(records, files, directories),
                    'inventory': {'USE': {'sha256': hashlib.sha256(flags).hexdigest(), 'bytes': len(flags)}}}
        audit = {'metadata': {'payload': 'lurker-install-0.1.0.tar.gz'},
                 'distfile': {'bytes': 8, 'sha256': 'a'*64, 'blake2b': 'b'*128, 'sha512': 'c'*128}}
        with TemporaryDirectory() as directory, patch('lurker_lab.suites.packages.gentoo_state.root_path', side_effect=Path):
            registration_path = Path(directory)
            path = registration_path/'USE'
            path.write_bytes(flags)
            evidence = installation_evidence(registration_path, database, audit)
            self.assertEqual(evidence['atom'], '=app-crypt/lurker-0.1.0::lurker-local')
            self.assertEqual(evidence['use_flags'], ['abi_x86_64', 'amd64', 'elibc_glibc', 'kernel_linux'])
            self.assertEqual(evidence['distfile'], {'name': audit['metadata']['payload'], **audit['distfile']})
            path.write_bytes(flags.replace(b'amd64', b'arm64'))
            with self.assertRaisesRegex(ValueError, 'USE flags changed'):
                installation_evidence(registration_path, database, audit)

    def test_extra_files_directories_changed_link_targets_and_missing_paths_fail(self):
        records, files, directories = registration()
        for changed in (records['CONTENTS'] + b'obj /etc/unrelated ' + b'a'*32 + b' 1700000000\n',
                        records['CONTENTS'] + b'dir /usr/lib/lurker/unplanned\n',
                        records['CONTENTS'].replace(b'../lib/lurker/bin/lurker ', b'../lib/lurker/bin/lurker-helper '),
                        records['CONTENTS'].replace(b'dir /usr/bin\n', b'')):
            with self.subTest(changed=changed[-100:]), self.assertRaises(ValueError):
                self.inspect({**records, 'CONTENTS': changed}, files, directories)

    def test_parser_rejects_duplicate_special_relative_escaping_and_ambiguous_records(self):
        for data in (b'dir /usr\ndir /usr\n', b'fif /usr/lib/lurker/pipe\n', b'dir usr\n', b'dir /usr/../etc\n',
                     b'obj /usr/file invalid 1\n', b'obj /usr/file ' + b'a'*32 + b' -1\n',
                     b'sym /usr/alias -> one -> two 1700000000\n', b'dir /usr/hidden\r\n'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                contents_records(data)

    def test_object_paths_with_spaces_are_parsed_from_the_native_trailing_fields(self):
        actual = contents_records(b'obj /usr/lib/lurker/a file ' + b'a'*32 + b' 1700000000\n')
        self.assertEqual(actual['usr/lib/lurker/a file']['mtime'], 1700000000)

    def test_wrong_kind_cannot_hide_behind_the_same_owned_filename(self):
        records, files, directories = registration()
        changed = deepcopy(records)
        changed['CONTENTS'] = changed['CONTENTS'].replace(b'dir /usr/bin\n', b'obj /usr/bin ' + b'a'*32 + b' 1700000000\n')
        with self.assertRaises(ValueError):
            self.inspect(changed, files, directories)
