from lurker_lab.common.scratch import scratch_root
import gzip
import hashlib
import io
from pathlib import Path, PurePosixPath
import platform
import shlex
import tarfile
import tempfile
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.common.formats.arch_metadata import DEPENDENCIES
from lurker_lab.common.formats.arch_package import archive_inventory, inspect_arch
from lurker_lab.common.commands import native_command
from packages import test_arch_metadata as metadata_fixtures
from packages import test_rpm_headers as fixtures
from packages import test_rpm_package as native_fixtures


def payload():
    expected = fixtures.files()
    contents = {}
    for name, record in expected.items():
        if 'symlink' not in record:
            data = b'inert Arch package bytes ' + name.encode()
            record['sha256'] = hashlib.sha256(data).hexdigest()
            contents[name] = data
    return expected, contents


class ArchArchiveControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.expected, self.contents = payload()

    def archive(self, change=None):
        package, build = metadata_fixtures.metadata()
        package = package.replace(b'size = 123', ('size = ' + str(sum(len(value) for value in self.contents.values()))).encode())
        entries = {}
        for name, data in {'.PKGINFO': package, '.BUILDINFO': build, **self.contents}.items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size, entry.mtime = (0o755 if self.expected.get(name, {}).get('executable') else 0o644), len(data), 1700000000
            entries[name] = (entry, data)
        for name, record in self.expected.items():
            if 'symlink' in record:
                entry = tarfile.TarInfo(name)
                entry.type, entry.mode, entry.linkname, entry.mtime = tarfile.SYMTYPE, 0o777, record['symlink'], 1700000000
                entries[name] = (entry, None)
            for parent in PurePosixPath(name).parents:
                if str(parent) == '.' or str(parent) in entries:
                    continue
                entry = tarfile.TarInfo(str(parent))
                entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o755, 1700000000
                entries[str(parent)] = (entry, None)
        lines = ['#mtree', '/set type=file uid=0 gid=0 mode=644']
        for name, (entry, data) in sorted(entries.items()):
            line = './' + name + ' time=1700000000.0 mode=' + format(entry.mode, 'o')
            if entry.isdir():
                line += ' type=dir'
            elif entry.issym():
                line += ' type=link link=' + entry.linkname
            else:
                line += ' size=' + str(len(data)) + ' sha256digest=' + hashlib.sha256(data).hexdigest()
            lines.append(line)
        mtree = gzip.compress(('\n'.join(lines) + '\n').encode())
        entry = tarfile.TarInfo('.MTREE')
        entry.mode, entry.size, entry.mtime = 0o644, len(mtree), 1700000000
        entries['.MTREE'] = (entry, mtree)
        if change:
            change(entries)
        path = self.root/'payload.tar'
        with tarfile.open(path, 'w:') as output:
            for name, (entry, data) in sorted(entries.items()):
                output.addfile(entry, io.BytesIO(data) if data is not None else None)
        return path

    def test_files_metadata_and_mtree_match_without_extracting_archive_members(self):
        actual = archive_inventory(self.archive(), self.expected)
        self.assertEqual(actual['files'], self.expected)
        self.assertTrue(actual['mtree']['valid'])
        self.assertEqual(set(actual['controls']), {'.PKGINFO', '.BUILDINFO', '.MTREE'})
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ['payload.tar'])

    def test_executable_controls_extended_attributes_and_changed_file_bytes_are_rejected(self):
        def changed_payload(entries):
            name = 'usr/lib/lurker/bin/lurker'
            entry, _ = entries[name]
            data = b'different inert bytes'
            entry.size = len(data)
            entries[name] = (entry, data)
        for change in (lambda entries: setattr(entries['.PKGINFO'][0], 'mode', 0o755),
                       lambda entries: entries['usr/lib/lurker/bin/lurker'][0].pax_headers.update({'SCHILY.xattr.security.capability': 'unsafe'}),
                       lambda entries: setattr(entries['usr/lib/lurker/bin/lurker'][0], 'uid', 1000), changed_payload):
            with self.subTest(change=change), self.assertRaises(ValueError):
                archive_inventory(self.archive(change), self.expected)

    def test_maintainer_code_traversal_and_unknown_files_cannot_be_admitted(self):
        for name in ('.INSTALL', '../escape', '/etc/unrelated', 'usr/lib/lurker/unplanned'):
            def change(entries):
                data = b'inert disallowed member'
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size = 0o644, len(data)
                entries[name] = (entry, data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                archive_inventory(self.archive(change), self.expected)


@unittest.skipUnless(native_fixtures.native_distribution() == 'arch', 'native Arch makepkg and zstd are required')
class NativeArchPackageControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='lurker-arch-control-', dir=scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.expected, self.contents = payload()

    def build(self, *, install_script=False):
        image = self.root/'image'
        for name, record in self.expected.items():
            path = image/name
            path.parent.mkdir(parents=True, exist_ok=True)
            if 'symlink' in record:
                path.symlink_to(record['symlink'])
            else:
                path.write_bytes(self.contents[name])
                path.chmod(0o755 if record['executable'] else 0o644)
        for directory in image.rglob('*'):
            if directory.is_dir() and not directory.is_symlink():
                directory.chmod(0o755)
        requirements = ' '.join(shlex.quote(value) for value in sorted(DEPENDENCIES | {'glibc>=2.39'}))
        text = "pkgname=lurker\npkgver=0.1.0\npkgrel=1\npkgdesc='Inert tool control'\narch=('x86_64')\nlicense=('GPL-3.0-only')\ndepends=(" + requirements + ")\noptions=('!strip' '!debug' '!lto' '!purge' '!zipman')\n"
        if install_script:
            (self.root/'inert.install').write_text('post_install() { /usr/bin/true; }\n')
            text += "install='inert.install'\n"
        text += 'package() {\n cp -a ' + shlex.quote(str(image)) + '/usr "$pkgdir/"\n}\n'
        (self.root/'PKGBUILD').write_text(text)
        config = self.root/'makepkg.conf'
        config.write_text('source /etc/makepkg.conf\n' + ''.join(
            f'{key}={shlex.quote(str(self.root))}\n'
            for key in ('PKGDEST', 'BUILDDIR', 'SRCDEST', 'SRCPKGDEST', 'LOGDEST')))
        native_command(self.root, 'native-build', ['/usr/bin/makepkg', '--config', str(config), '--nodeps', '--noconfirm'], self.root,
                       {'HOME': str(self.root), 'PATH': '/usr/bin:/bin'})
        packages = list(self.root.glob('lurker-*.pkg.tar.zst'))
        self.assertEqual(len(packages), 1)
        return packages[0]

    def test_native_package_headers_payload_and_mtree_match_the_inert_source(self):
        package = self.build()
        actual = inspect_arch(package, sha256_file(package), self.expected, '0.1.0', platform.machine(), '2.39', self.root/'audit')
        self.assertTrue(actual['valid'])
        self.assertTrue(actual['mtree']['valid'])
        self.assertTrue(actual['hooks_absent'])
        self.assertEqual(actual['files'], self.expected)

    def test_native_install_script_is_rejected_without_executing_it(self):
        package = self.build(install_script=True)
        with self.assertRaises(ValueError):
            inspect_arch(package, sha256_file(package), self.expected, '0.1.0', platform.machine(), '2.39', self.root/'audit')
