import hashlib
import unittest

from lurker_lab.common.formats.gentoo_metadata import inspect_metadata, repository_files


COMMIT = 'a' * 40


class GentooMetadataControls(unittest.TestCase):
    def controls(self):
        controls, payload = repository_files('0.1.0', COMMIT, 'x86_64', '2.39')
        checksums = {name: hashlib.new(name, b'inert distfile').hexdigest() for name in ('blake2b', 'sha512')}
        controls['repository/app-crypt/lurker/Manifest'] = ('DIST ' + payload + ' 14 BLAKE2B ' + checksums['blake2b']
                                                        + ' SHA512 ' + checksums['sha512'] + '\n').encode()
        return controls, checksums

    def inspect(self, controls, checksums):
        return inspect_metadata(controls, '0.1.0', COMMIT, 'x86_64', '2.39', 14, checksums)

    def test_fixed_repository_has_complete_distfile_binding(self):
        controls, checksums = self.controls()
        actual = self.inspect(controls, checksums)
        self.assertEqual(actual['name'], 'app-crypt/lurker')
        self.assertEqual(actual['payload_checksums'], checksums)
        self.assertEqual(len(actual['control_sha256']), 5)

    def test_ebuild_cannot_add_hooks_code_or_change_runtime_dependencies(self):
        controls, checksums = self.controls()
        name = 'repository/app-crypt/lurker/lurker-0.1.0.ebuild'
        for value in (controls[name] + b'pkg_postinst() { /usr/bin/true; }\n',
                      controls[name].replace(b'EAPI=8', b'EAPI=9'),
                      controls[name].replace(b'    sys-fs/cryptsetup\n', b''),
                      controls[name].replace(b'cp -a usr', b'cp -a unrelated'),
                      controls[name].replace(b'KEYWORDS="~amd64"', b'KEYWORDS="~arm64"')):
            with self.subTest(value=value[-80:]), self.assertRaises(ValueError):
                self.inspect({**controls, name: value}, checksums)

    def test_repository_and_manifest_cannot_have_extra_content_or_wrong_digest(self):
        controls, checksums = self.controls()
        for changed in ({**controls, 'repository/profiles/repo_name': b'other\n'},
                        {**controls, 'repository/metadata/layout.conf': b'masters = gentoo\n'},
                        {**controls, 'repository/app-crypt/lurker/Manifest': controls['repository/app-crypt/lurker/Manifest'] + b'EBUILD extra\n'},
                        {**controls, 'repository/app-crypt/lurker/files/extra.patch': b'inert'},
                        {name: value for name, value in controls.items() if name != 'repository/profiles/categories'}):
            with self.subTest(names=sorted(changed)), self.assertRaises(ValueError):
                self.inspect(changed, checksums)
        with self.assertRaises(ValueError):
            self.inspect(controls, {**checksums, 'blake2b': '0' * 128})

    def test_input_fields_cannot_inject_recipe_text_or_select_unknown_architecture(self):
        for version, commit, architecture, floor in (('1; id', COMMIT, 'x86_64', '2.39'),
                                                   ('0.1.0', 'bad', 'x86_64', '2.39'),
                                                   ('0.1.0', COMMIT, 'other', '2.39'),
                                                   ('0.1.0', COMMIT, 'x86_64', '2.39\ncode')):
            with self.subTest(version=version, architecture=architecture), self.assertRaises(ValueError):
                repository_files(version, commit, architecture, floor)
        arm, _ = repository_files('0.1.0', COMMIT, 'aarch64', '2.39')
        self.assertIn(b'KEYWORDS="~arm64"', arm['repository/app-crypt/lurker/lurker-0.1.0.ebuild'])
