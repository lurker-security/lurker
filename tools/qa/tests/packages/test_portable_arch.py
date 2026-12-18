import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from packages import test_linux_luks as luks

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages.portable_arch import (
    BACKENDS, BACKEND_NAMES, CRYPTO, LICENSES, MANIFEST, PRODUCTS, PROVENANCE, ROOT, inspect_package,
)
from packages import test_arch_package as archives
from packages import test_portable_arch_runtime as runtime


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True).encode()


@unittest.skipUnless(all(Path(p).is_file() for p in ('/usr/bin/prlimit', '/usr/bin/zstd')), 'Linux zstd and prlimit')
class PortableArchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.identity = Identity('archlinux', 'Linux', 'x86_64', 'different-kernel', 'arch', '', 1000, '', '', '', '')
        self.contents, self.expected = {}, {}
        self.commit = 'c'*40

    def write(self, name, data, executable=False):
        self.contents[name] = data
        self.expected[name] = {'sha256': sha(data), 'executable': executable}
        return self.expected[name]

    def release(self):
        def private(name, data, executable=False):
            return self.write(ROOT + name, data, executable)

        platform = {'architecture': 'x86_64', 'os': 'Linux'}
        for name in sorted(runtime.REQUIRED):
            private(name, runtime.elf(), True)
        for name, data in luks.components(sha(runtime.elf()), needed=()).items():
            private(name, data)
        for product in ('lurker', 'lurker-desktop'):
            self.expected['usr/bin/' + product] = {'symlink': '../lib/lurker/bin/' + product}
        for backend in ('cryfs', 'gocryptfs'):
            private(LICENSES + backend + '/LICENSE', b'notice')
            private(PROVENANCE + backend + '.json', encoded({'backend': backend, 'sha256': sha(runtime.elf()),
                                                            'license_files': {'LICENSE': sha(b'notice')}}))
        for name in ('LURKER-LICENSE', 'fonts/InterTight-OFL.txt', 'fonts/JetBrainsMono-OFL.txt', 'fonts/README.md'):
            private(LICENSES + name, b'notice')
        packages = private(LICENSES + 'rust/packages.json', encoded({'products': PRODUCTS, 'packages': ['rust']}))
        private(PROVENANCE + 'rust-binaries.json', encoded(platform | {
            'backend': 'binaries', 'rust_notices': {'files': {'packages.json': packages}},
            'files': {name: {'sha256': sha(runtime.elf())} for name in PRODUCTS}}))
        vera = {name: self.expected[ROOT + BACKENDS + name] for name in ('lurker-veracrypt', 'lurker-veracrypt-create')}
        for name in ('creator-source.json', 'userspace-crypto-source.json', 'private-libraries.json'):
            vera[name] = private(PROVENANCE + 'veracrypt-userspace/' + name, b'{}')
        private(BACKENDS + 'private-libraries.json', b'{}')
        vera['licenses/VeraCrypt.txt'] = private(LICENSES + 'veracrypt-userspace/VeraCrypt.txt', b'notice')
        private(PROVENANCE + 'veracrypt-userspace/artifact-manifest.json',
                encoded(platform | {'backend': 'veracrypt-userspace', 'files': vera}))
        private(CRYPTO + 'lurker-cryptomator', b'inert launcher', True)
        private(CRYPTO + 'runtime/lib/modules', b'java')
        private(CRYPTO + 'runtime/lib/server/libjvm.so', runtime.elf())
        crypto = {key.removeprefix(ROOT + CRYPTO): value['sha256']
                  for key, value in self.expected.items() if key.startswith(ROOT + CRYPTO)}
        private(CRYPTO + 'manifest.json', encoded(platform | {'backend': 'cryptomator', 'files': crypto}))
        files = {key.removeprefix(ROOT): value for key, value in self.expected.items() if key.startswith(ROOT)}
        manifest = platform | {'schema': 1, 'source_commit': self.commit, 'selected_backends': BACKEND_NAMES,
                               'bundled_artifacts': luks.ARTIFACTS,
                               'files': files, 'desktop_runtime': {'X11': True}, 'native_dependencies': runtime.dependencies()}
        private(MANIFEST, encoded(manifest))
        from lurker_lab.common.recipes.linux_assets import ASSETS
        root = Path(__file__).resolve().parents[4]
        for name, destination in ASSETS.items():
            self.write(destination, (root / name).read_bytes())

    def inspect(self, *, change=None, suffix=b'', product_commit=None):
        archive = archives.ArchArchiveControls.archive(self, change)
        package = self.root / 'supplied.pkg.tar.zst'
        package.write_bytes(subprocess.check_output(['/usr/bin/zstd', '-c'], input=archive.read_bytes() + suffix))
        with tempfile.TemporaryDirectory(dir=self.root) as audit:
            return inspect_package(package, self.identity, Path(audit), product_commit=product_commit)

    def test_files_are_sufficient_for_installer_metadata(self):
        self.release()
        result = self.inspect()
        self.assertEqual(result, {'version': '0.1.0', 'product_commit': self.commit, 'files': self.expected,
                                  'native': {'architecture': 'x86_64', 'distribution': 'arch', 'glibc_floor': '2.39'}})
        self.assertFalse((self.root / 'usr').exists())
        with self.assertRaisesRegex(ValueError, 'revision'):
            self.inspect(product_commit='b'*40)

    def test_unknown_revision_is_not_inferred(self):
        self.commit = None
        self.release()
        self.assertIsNone(self.inspect(product_commit='a'*40)['product_commit'])

    def test_arch_dependencies_must_match_bundled_requirements(self):
        self.release()
        manifest = json.loads(self.contents[ROOT + MANIFEST])
        manifest['native_dependencies'][0]['dependencies'][0]['required_versions'] = ['GLIBC_2.41']
        self.write(ROOT + MANIFEST, encoded(manifest))
        with self.assertRaisesRegex(ValueError, 'dependencies differ'):
            self.inspect()

    def test_extra_controls_and_bytes_are_refused(self):
        self.release()
        def hook(entries):
            entries['.INSTALL'] = (tarfile.TarInfo('.INSTALL'), b'')
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            self.inspect(change=hook)
        with self.assertRaisesRegex(ValueError, 'end records'):
            self.inspect(suffix=b'extra')
        self.write('usr/share/icons/hicolor/48x48/apps/io.lurker.desktop.png', b'changed icon')
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            self.inspect()

    def test_missing_engine_and_unsafe_link(self):
        self.release()
        def escape(entries):
            entries[ROOT + "bin/lurker"][0].size = 0
            entries[ROOT + 'bin/lurker'][0].type = tarfile.SYMTYPE
            entries[ROOT + 'bin/lurker'][0].linkname = '../bin/lurker'
        with self.assertRaisesRegex(ValueError, 'link cycle'):
            self.inspect(change=escape)
        del self.contents[ROOT + BACKENDS + 'cryfs']
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            self.inspect()

    def test_truncated_frame_discards_expanded_bytes_and_preserves_diagnostics(self):
        path = self.root / 'invalid.pkg.tar.zst'
        path.write_bytes(subprocess.check_output(['/usr/bin/zstd', '-c'], input=b'incomplete')[:-1])
        with self.assertRaisesRegex(ValueError, 'decompression failed'):
            inspect_package(path, self.identity, self.root)
        self.assertFalse((self.root / 'archive/stdout').exists())
        self.assertTrue((self.root / 'archive/stderr').read_bytes())

    def test_rejects_other_hosts_links_and_non_zstd_files(self):
        path = self.root / 'invalid.pkg.tar.zst'
        path.write_bytes(b'not compressed')
        link = self.root / 'link'
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, 'without links'):
            inspect_package(link, self.identity, self.root)
        with self.assertRaisesRegex(ValueError, 'frame header'):
            inspect_package(path, self.identity, self.root)
        wrong = Identity(**(self.identity.record() | {'distribution': 'debian'}))
        with self.assertRaisesRegex(ValueError, 'Arch Linux'):
            inspect_package(path, wrong, self.root)
