from copy import deepcopy
import hashlib
import io
from pathlib import Path, PurePosixPath
import platform
import tarfile
import tempfile
import unittest

from lurker_lab.common.formats.gentoo_metadata import repository_files
from lurker_lab.common.records import sha256_file
from lurker_lab.common.formats.gentoo_package import archive_inventory, inspect_gentoo
from packages import test_arch_package as payload_fixtures
from packages.test_gentoo_metadata import COMMIT


class GentooBundleControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.files, self.contents = payload_fixtures.payload()

    def member(self, name, data=None, *, link=None, executable=False):
        member = tarfile.TarInfo(name)
        member.uid, member.gid = 1300, 1300
        member.type = tarfile.SYMTYPE if link is not None else tarfile.DIRTYPE if data is None else tarfile.REGTYPE
        member.mode = 0o777 if link is not None else 0o755 if data is None or executable else 0o644
        member.size = 0 if data is None else len(data)
        if link is not None:
            member.linkname = link
        return member, data

    def write(self, entries):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as output:
            for member, content in entries.values():
                output.addfile(member, io.BytesIO(content) if content is not None else None)
        return data.getvalue()

    def bundle(self, *, payload_change=None, outer_change=None):
        inner = {'lurker-install': self.member('lurker-install')}
        for relative, expected in self.files.items():
            name = 'lurker-install/' + relative
            inner[name] = self.member(name, self.contents.get(relative), link=expected.get('symlink'), executable=expected.get('executable', False))
            for parent in PurePosixPath(name).parents:
                if str(parent) != '.':
                    inner.setdefault(str(parent), self.member(str(parent)))
        if payload_change:
            payload_change(inner)
        data = self.write(inner)
        controls, name = repository_files('0.1.0', COMMIT, 'x86_64', '2.39')
        checksums = {algorithm: hashlib.new(algorithm, data).hexdigest() for algorithm in ('blake2b', 'sha512')}
        controls['repository/app-crypt/lurker/Manifest'] = ('DIST ' + name + ' ' + str(len(data)) + ' BLAKE2B ' + checksums['blake2b']
                                                        + ' SHA512 ' + checksums['sha512'] + '\n').encode()
        outer = {}
        for name, content in {**controls, 'distfiles/' + name: data}.items():
            outer[name] = self.member(name, content)
            for parent in PurePosixPath(name).parents:
                if str(parent) != '.':
                    outer.setdefault(str(parent), self.member(str(parent)))
        if outer_change:
            outer_change(outer)
        path = self.root/'candidate.gentoo.tar.gz'
        path.write_bytes(self.write(outer))
        return path

    def inspect(self, path):
        return archive_inventory(path, self.files, '0.1.0', COMMIT, 'x86_64', '2.39')

    def test_complete_double_archive_has_bound_recipe_and_payload_without_extraction(self):
        actual = self.inspect(self.bundle())
        self.assertEqual(actual['files'], self.files)
        self.assertEqual(actual['archive_owner'], {'uid': 1300, 'gid': 1300})
        self.assertIn('usr/lib/lurker/bin', actual['directories'])
        self.assertEqual(set(actual['distfile']), {'bytes', 'sha256', 'blake2b', 'sha512'})
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ['candidate.gentoo.tar.gz'])

    def test_manifest_and_ebuild_changes_are_rejected_before_any_code_can_execute(self):
        for name, data in (('repository/app-crypt/lurker/Manifest', b'DIST missing 1 SHA512 ' + b'a'*128 + b'\n'),
                           ('repository/app-crypt/lurker/lurker-0.1.0.ebuild', b'EAPI=8\npkg_postinst() { touch marker; }\n')):
            def change(entries):
                entries[name] = self.member(name, data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(self.bundle(outer_change=change))
        self.assertFalse((self.root/'marker').exists())

    def test_changed_product_and_unplanned_paths_fail_even_with_fresh_manifest_hashes(self):
        for name in ('lurker-install/usr/lib/lurker/bin/lurker', 'lurker-install/usr/lib/lurker/extra',
                     'lurker-install/etc/unrelated', '../escape', '/absolute'):
            def change(entries):
                entries[name] = self.member(name, b'changed inert bytes', executable=True)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(self.bundle(payload_change=change))

    def test_owner_special_bits_hardlinks_extended_attributes_and_duplicate_members_fail(self):
        name = 'lurker-install/usr/lib/lurker/bin/lurker'
        def duplicate(entries):
            entries['duplicate-key'] = deepcopy(entries[name])
        for change in (lambda entries: setattr(entries[name][0], 'uid', 0),
                       lambda entries: setattr(entries[name][0], 'gid', 0),
                       lambda entries: setattr(entries[name][0], 'mode', 0o4755),
                       lambda entries: setattr(entries[name][0], 'type', tarfile.LNKTYPE),
                       lambda entries: entries[name][0].pax_headers.update({'SCHILY.xattr.security.capability': 'unsafe'}), duplicate):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.inspect(self.bundle(payload_change=change))

    def test_repository_extras_directory_links_and_nonregular_controls_are_rejected(self):
        for name, entry in (('repository/app-crypt/lurker/files/extra.patch', self.member('repository/app-crypt/lurker/files/extra.patch', b'inert')),
                            ('repository/profiles', self.member('repository/profiles', link='elsewhere')),
                            ('repository/profiles/repo_name', self.member('repository/profiles/repo_name', link='categories'))):
            def change(entries):
                entries[name] = entry
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(self.bundle(outer_change=change))

    def test_payload_links_need_real_internal_targets_and_directory_ancestors(self):
        relative = 'usr/lib/lurker/unsafe'
        name = 'lurker-install/' + relative
        for target in ('../../../../../etc/passwd', 'missing', 'unsafe'):
            def change(entries):
                entries[name] = self.member(name, link=target)
            self.files[relative] = {'symlink': target}
            try:
                with self.subTest(target=target), self.assertRaises(ValueError):
                    self.inspect(self.bundle(payload_change=change))
            finally:
                self.files.pop(relative)
        with self.assertRaises(ValueError):
            self.inspect(self.bundle(payload_change=lambda entries: entries.pop('lurker-install/usr/lib')))

    def test_internal_directory_links_are_validated_without_following_them_on_disk(self):
        relative = 'usr/lib/lurker/runtime/lib/original/library.so'
        self.contents[relative] = b'inert library bytes'
        self.files[relative] = {'sha256': hashlib.sha256(self.contents[relative]).hexdigest(), 'executable': False}
        self.files['usr/lib/lurker/runtime/lib/alias'] = {'symlink': 'original'}
        actual = self.inspect(self.bundle())
        self.assertEqual(actual['files'], self.files)


def native_gentoo():
    path = Path('/etc/os-release')
    return platform.system() == 'Linux' and path.is_file() and any(
        line.startswith('ID=') and line[3:].strip().strip('\'"') == 'gentoo' for line in path.read_text().splitlines())


@unittest.skipUnless(native_gentoo(), 'native Gentoo profile is required')
class NativeGentooAuditControls(unittest.TestCase):
    def setUp(self):
        self.fixture = GentooBundleControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_native_identity_and_complete_archive_digest_are_verified(self):
        package = self.fixture.bundle()
        actual = inspect_gentoo(package, sha256_file(package), self.fixture.files, '0.1.0', COMMIT, platform.machine(), '2.39')
        self.assertTrue(actual['valid'])
        self.assertTrue(actual['recipe_exact'])
        self.assertEqual(actual['source_commit'], COMMIT)

    def test_changed_bundle_digest_is_rejected_before_metadata_can_be_admitted(self):
        package = self.fixture.bundle()
        with self.assertRaises(ValueError):
            inspect_gentoo(package, '0' * 64, self.fixture.files, '0.1.0', COMMIT, platform.machine(), '2.39')
