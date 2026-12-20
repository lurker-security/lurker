import hashlib
import unittest

from lurker_lab.common.formats.netbsd_metadata import inspect_build_info, inspect_plist, validate_dependencies
from packages.test_pkg_package import expected_payload


def metadata():
    data, old = expected_payload()
    files, contents = {}, {}
    for name, record in old.items():
        current = name.replace('usr/local/', 'usr/pkg/').replace('$Nested', '-Nested')
        if 'symlink' in record:
            files[current] = {'symlink': record['symlink'].replace('$Nested', '-Nested')}
        else:
            files[current] = dict(record)
            contents[current] = data[name]
    checksums = {name: hashlib.md5(value, usedforsecurity=False).hexdigest() for name, value in contents.items()}
    rows = ['@name lurker-0.1.0', '@cwd /usr/pkg', '@blddep sudo-1.9.17p1', '@pkgdep sudo>=1.9.17p1', '@owner root', '@group wheel']
    for name, record in sorted(files.items()):
        rows += [name.removeprefix('usr/pkg/'), '@comment Symlink:' + record['symlink'] if 'symlink' in record else '@comment MD5:' + checksums[name]]
    rows += ['@cwd /usr/pkg', '@ignore', '+COMMENT', '@ignore', '+DESC', '@ignore', '+BUILD_INFO']
    build = b'OPSYS=NetBSD\nOS_VERSION=11.1\nMACHINE_ARCH=x86_64\nPKGTOOLS_VERSION=20260227\nPKGPATH=security/lurker\nCATEGORIES=security\nLICENSE=gnu-gpl-v3\n'
    return ('\n'.join(rows) + '\n').encode(), build, files, contents, checksums


class NetbsdMetadataControls(unittest.TestCase):
    def inspect(self, data, *, files=None, checksums=None):
        _, _, expected, _, native = metadata()
        return inspect_plist(data, files or expected, '0.1.0', ['sudo-1.9.17p1'], checksums or native)

    def test_native_packing_list_has_exact_payload_dependencies_and_removal_scope(self):
        data, _, files, _, checksums = metadata()
        actual = self.inspect(data)
        self.assertEqual(actual['files'], sorted(files))
        self.assertEqual(actual['native_md5'], checksums)
        self.assertTrue(actual['executable_directives_absent'])

    def test_identity_prefix_ownership_and_dependency_changes_are_rejected(self):
        data = metadata()[0]
        for changed in (data.replace(b'lurker-0.1.0', b'lurker-0.2.0'), data.replace(b'@cwd /usr/pkg', b'@cwd /etc', 1),
                        data.replace(b'@owner root', b'@owner other'), data.replace(b'@group wheel', b'@group other'),
                        data.replace(b'@pkgdep sudo>=1.9.17p1', b'@pkgdep sudo-*'), data.replace(b'@blddep sudo-1.9.17p1\n', b'')):
            with self.subTest(changed=changed[:80]), self.assertRaises(ValueError):
                self.inspect(changed)

    def test_executable_directives_cannot_hide_between_valid_entries_or_metadata(self):
        data = metadata()[0]
        for directive in (b'@exec true', b'@unexec true', b'@mode 4755', b'@cwd /foreign', b'@pkgdir /etc', b'@ignore\n+INSTALL'):
            for changed in (data.replace(b'@owner root\n', directive + b'\n@owner root\n'), data + directive + b'\n'):
                with self.subTest(directive=directive), self.assertRaises(ValueError):
                    self.inspect(changed)

    def test_missing_duplicate_and_changed_file_or_checksum_records_are_rejected(self):
        data, _, _, _, checksums = metadata()
        original = checksums['usr/pkg/bin/lurker'].encode()
        for changed in (data.replace(b'bin/lurker\n', b'bin/lurker\nbin/lurker\n'), data.replace(original, b'0'*32),
                        data.replace(b'libexec/lurker/runtime/current\n', b''), data.replace(b'Symlink:java-Nested.class', b'Symlink:foreign'),
                        data.replace(b'@pkgdep sudo>=1.9.17p1\n', b'@pkgdep sudo>=1.9.17p1\n@pkgdep sudo>=1.9.17p1\n')):
            with self.subTest(changed=changed[:100]), self.assertRaises(ValueError):
                self.inspect(changed)

    def test_dependency_values_cannot_be_urls_patterns_or_repeated_identities(self):
        for value in (['sudo-*'], ['https://foreign/package'], ['sudo-1.0', 'sudo-1.0'], ['zlib-1.0', 'sudo-1.0'], ['invalid']):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_dependencies(value)

    def test_build_information_matches_the_observed_native_context(self):
        actual = inspect_build_info(metadata()[1], '11.1', 'x86_64', '20260227')
        self.assertEqual(actual['system'], 'NetBSD')
        self.assertEqual(actual['pkgpath'], 'security/lurker')

    def test_build_context_cannot_change_release_architecture_tools_or_add_hidden_fields(self):
        data = metadata()[1]
        for changed in (data.replace(b'OS_VERSION=11.1', b'OS_VERSION=11.0'), data.replace(b'MACHINE_ARCH=x86_64', b'MACHINE_ARCH=other'),
                        data.replace(b'PKGTOOLS_VERSION=20260227', b'PKGTOOLS_VERSION=20250101'), data + b'OPSYS=NetBSD\n',
                        data + b'UNPLANNED=field\n', data.replace(b'NetBSD\nOS_VERSION', b'NetBSD\x0bOS_VERSION')):
            with self.subTest(changed=changed[-60:]), self.assertRaises(ValueError):
                inspect_build_info(changed, '11.1', 'x86_64', '20260227')
