from copy import deepcopy
import gzip
import hashlib
import io
from pathlib import Path
import platform
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.formats.netbsd_metadata import inspect_build_info, inspect_plist
from lurker_lab.common.formats.netbsd_package import archive_inventory, inspect_netbsd
from netbsd import test_netbsd_metadata as fixtures


class NetbsdArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        _, self.build_info, self.files, self.contents, _ = fixtures.metadata()

    def controls(self):
        rows = ['@name lurker-0.1.0', '@cwd /usr/pkg', '@blddep sudo-1.9.17p1', '@pkgdep sudo>=1.9.17p1', '@owner root', '@group wheel']
        for name, record in sorted(self.files.items()):
            comment = 'Symlink:' + record['symlink'] if 'symlink' in record else 'MD5:' + hashlib.md5(self.contents[name], usedforsecurity=False).hexdigest()
            rows += [name.removeprefix('usr/pkg/'), '@comment ' + comment]
        if "usr/pkg/share/lurker/lurker_runtime" in self.files:
            rows += ["@exec /bin/sh /usr/pkg/share/lurker/lurker_runtime install",
                     "@unexec /bin/sh /etc/rc.d/lurker_runtime remove"]
        rows += ['@cwd /usr/pkg', '@ignore', '+COMMENT', '@ignore', '+DESC', '@ignore', '+BUILD_INFO']
        return {'+CONTENTS': ('\n'.join(rows) + '\n').encode(), '+COMMENT': b'Encrypted storage manager',
                '+DESC': b'Inert independent package control', '+BUILD_INFO': self.build_info}

    def archive(self, change=None):
        entries = {}
        for name, data in self.controls().items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = (0o444 if name in {'+COMMENT', '+DESC'} else 0o644), len(data)
            entries[name] = (entry, data)
        for rooted, record in self.files.items():
            name = rooted.removeprefix('usr/pkg/')
            entry = tarfile.TarInfo(name)
            if 'symlink' in record:
                entry.type, entry.mode, entry.linkname = tarfile.SYMTYPE, 0o755, record['symlink']
                entries[name] = (entry, None)
            else:
                data = self.contents[rooted]
                entry.size, entry.mode = len(data), 0o755 if record['executable'] else 0o644
                entries[name] = (entry, data)
        for entry, _ in entries.values():
            entry.uid, entry.gid, entry.uname, entry.gname, entry.mtime = 0, 0, 'root', 'wheel', 1700000000
            entry.pax_headers = {'hdrcharset': 'BINARY'}
        if change:
            change(entries)
        package = self.root/'candidate.tgz'
        with tarfile.open(package, 'w:gz') as output:
            for entry, data in entries.values():
                output.addfile(entry, io.BytesIO(data) if data is not None else None)
        return package

    def inspect(self, package):
        value = archive_inventory(package, self.files)
        inspect_plist(value['controls']['+CONTENTS'], self.files, '0.1.0', ['sudo-1.9.17p1'], value['native_md5'])
        inspect_build_info(value['controls']['+BUILD_INFO'], '11.1', 'x86_64', '20260227')
        return value

    def test_archive_payload_and_native_checksums_match_without_member_extraction(self):
        value = self.inspect(self.archive())
        self.assertEqual(value['files'], self.files)
        self.assertEqual(len(value['controls']), 4)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ['candidate.tgz'])

    def test_changed_bytes_owners_special_modes_links_or_attributes_cannot_be_admitted(self):
        name = 'bin/lurker'
        def content(entries):
            entry, _ = entries[name]
            data = b'different native package bytes'
            entry.size = len(data)
            entries[name] = (entry, data)
        for change in (content, lambda entries: setattr(entries[name][0], 'uid', 1300),
                       lambda entries: setattr(entries[name][0], 'uname', 'other'), lambda entries: setattr(entries[name][0], 'mode', 0o4755),
                       lambda entries: setattr(entries[name][0], 'type', tarfile.LNKTYPE),
                       lambda entries: entries[name][0].pax_headers.update({'SCHILY.xattr.security.capability': 'unsafe'})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.inspect(self.archive(change))

    def test_duplicate_members_unplanned_controls_and_extra_payload_fail(self):
        for name in ('+INSTALL', '../escape', '/absolute', 'share/lurker/unplanned'):
            def change(entries):
                entry, data = deepcopy(entries['bin/lurker'])
                entry.name = name
                entries['extra'] = (entry, data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(self.archive(change))
        with self.assertRaises(ValueError):
            self.inspect(self.archive(lambda entries: entries.update({'duplicate': deepcopy(entries['+CONTENTS'])})))

    def test_internal_directory_links_are_resolved_using_only_inventoried_ancestors(self):
        name = 'usr/pkg/libexec/lurker/runtime/real/library.so'
        data = b'inert internal library'
        self.files[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'executable': False}
        self.contents[name] = data
        self.files['usr/pkg/libexec/lurker/runtime/alias'] = {'symlink': 'real'}
        self.assertEqual(self.inspect(self.archive())['files'], self.files)

    def test_escaping_cyclic_and_missing_link_targets_are_rejected(self):
        name = 'usr/pkg/libexec/lurker/runtime/current'
        for target in ('../../../../../../etc/passwd', 'current', 'missing', '../../../../../'):
            self.files[name] = {'symlink': target}
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.inspect(self.archive())

    def test_a_second_archive_or_excessive_zero_padding_is_rejected(self):
        for data in (b'not an admitted archive member', b'\0' * (1024**2+1)):
            package = self.archive()
            with package.open('ab') as output:
                output.write(gzip.compress(data))
            with self.subTest(bytes=len(data)), self.assertRaises(ValueError):
                self.inspect(package)

    def test_a_valid_gzip_stream_cannot_hide_missing_tar_end_records(self):
        package = self.archive()
        raw = gzip.decompress(package.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as source:
            ending = max(member.offset_data + ((member.size+511)//512)*512 for member in source)
        package.write_bytes(gzip.compress(raw[:ending]))
        with self.assertRaises(ValueError):
            self.inspect(package)


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD pkg_create is required')
class NativeNetbsdPackageControls(unittest.TestCase):
    def setUp(self):
        self.fixture = NetbsdArchiveControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.files = self.fixture.root, self.fixture.files

    def build(self, *, script=False):
        image = self.root/'image'
        for name, record in self.files.items():
            path = image/name.removeprefix('usr/pkg/')
            path.parent.mkdir(parents=True, exist_ok=True)
            if 'symlink' in record:
                path.symlink_to(record['symlink'])
            else:
                path.write_bytes(self.fixture.contents[name])
                path.chmod(0o755 if record['executable'] else 0o644)
        observed = native_query(self.root, 'pkgtools', ['/usr/sbin/pkg_create', '-V'], timeout=30, limit=1024**2)
        self.assertEqual(observed['exit'], 0)
        self.tools = Path(observed['stdout']['path']).read_text().strip()
        self.architecture = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(platform.machine(), platform.machine())
        metadata = self.root/'build-info'
        metadata.write_text('OPSYS=NetBSD\nOS_VERSION=' + platform.release() + '\nMACHINE_ARCH=' + self.architecture
                            + '\nPKGTOOLS_VERSION=' + self.tools + '\nPKGPATH=security/lurker\nCATEGORIES=security\nLICENSE=gnu-gpl-v3\n')
        plist = self.root/'plist'
        plist.write_text('@owner root\n@group wheel\n' + '\n'.join(name.removeprefix('usr/pkg/') for name in sorted(self.files)) + '\n')
        package = self.root/'lurker-0.1.0.tgz'
        args = ['/usr/sbin/pkg_create', '-c', '-Encrypted storage manager', '-d', '-Inert package control', '-B', str(metadata),
                '-f', str(plist), '-p', str(image), '-I', '/usr/pkg', '-u', 'root', '-g', 'wheel']
        if script:
            hook = self.root/'inert.install'
            hook.write_text('touch ' + str(self.root/'must-not-exist') + '\n')
            args += ['-i', str(hook)]
        result = native_query(self.root, 'build', [*args, str(package)], timeout=60, limit=1024**2)
        self.assertEqual(result['exit'], 0)
        return package

    def inspect(self, package, sha=None):
        return inspect_netbsd(package, sha or sha256_file(package), self.files, '0.1.0', platform.release(), self.architecture, self.tools, [])

    def test_native_pkg_create_output_passes_independent_complete_audit(self):
        actual = self.inspect(self.build())
        self.assertTrue(actual['valid'])
        self.assertTrue(actual['scripts_absent'])
        self.assertEqual(actual['files'], self.files)

    def test_native_install_script_is_rejected_without_execution(self):
        package = self.build(script=True)
        with self.assertRaises(ValueError):
            self.inspect(package)
        self.assertFalse((self.root/'must-not-exist').exists())

    def test_wrong_archive_digest_is_rejected_before_native_metadata_credit(self):
        package = self.build()
        with self.assertRaises(ValueError):
            self.inspect(package, '0'*64)
