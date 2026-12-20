import hashlib
from pathlib import Path
import plistlib
import tempfile
import unittest

from lurker_lab.common.formats.mach_o import inspect_macho
from lurker_lab.common.formats.macos_app import inspect_app, linkage_targets, tree_files
from packages.test_mach_o import image, linkage


class MacAppAuditTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / 'Lurker.app'
        self.root.mkdir(mode=0o755)
        info = {'CFBundleName': 'Lurker', 'CFBundleDisplayName': 'Lurker', 'CFBundleIdentifier': 'org.lurker.desktop',
                'CFBundleExecutable': 'lurker-desktop', 'CFBundleIconFile': 'Lurker.icns', 'CFBundlePackageType': 'APPL',
                'CFBundleShortVersionString': '0.1.0', 'CFBundleVersion': '0.1.0', 'CFBundleInfoDictionaryVersion': '6.0',
                'NSHighResolutionCapable': True, 'NSPrincipalClass': 'NSApplication',
                'NSHumanReadableCopyright': 'Licensed under GPL-3.0-only. See LICENSE.txt.', 'LSMinimumSystemVersion': '26.0'}
        self.put('Contents/Info.plist', plistlib.dumps(info))
        self.put('Contents/PkgInfo', b'APPL????')
        png = (Path(__file__).resolve().parents[4] / "assets/branding/generated/lurker-1024.png").read_bytes()
        chunk = b"ic10" + (len(png) + 8).to_bytes(4, "big") + png
        self.put("Contents/Resources/Lurker.icns", b"icns" + (len(chunk) + 8).to_bytes(4, "big") + chunk)
        self.put('Contents/_CodeSignature/CodeResources', b'inert fixture seal; native codesign tested separately')
        self.expected = {}
        for name in ('lurker', 'lurker-helper', 'lurker-desktop'):
            relative = 'Contents/MacOS/' + name
            path = self.put(relative, image(), 0o755)
            self.expected[relative] = {'native': inspect_macho(path), 'mode': 0o755}
        self.put('Contents/Resources/LICENSE.txt', b'fixed source license')
        self.expected['Contents/Resources/LICENSE.txt'] = {'sha256': hashlib.sha256(b'fixed source license').hexdigest(), 'bytes': 20, 'mode': 0o644}

    def put(self, name, data, mode=0o644):
        path = self.root / name
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def inspect(self):
        return inspect_app(self.root, 'arm64', '0.1.0', self.expected)

    def test_missing_or_truncated_icon_representations_are_rejected(self):
        for payload in (b"", b"ic10" + (44).to_bytes(4, "big") + b"short"):
            self.put("Contents/Resources/Lurker.icns", b"icns" + (len(payload) + 8).to_bytes(4, "big") + payload)
            with self.assertRaisesRegex(ValueError, "app icon"):
                self.inspect()

    def test_all_products_and_independent_resources_are_bound(self):
        observed = self.inspect()
        self.assertTrue(observed['valid'])
        self.assertEqual(len(observed['native']), 3)
        self.assertEqual(observed['files'], tree_files(self.root))

    def test_declared_empty_runtime_directories_and_generated_frameworks_are_recorded(self):
        name = 'Contents/Resources/backends/cryptomator/empty-runtime-directory'
        for directory in ('Contents/Resources/backends', 'Contents/Resources/backends/cryptomator', name):
            (self.root / directory).mkdir(mode=0o755)
        self.expected[name] = {'directory': True}
        (self.root / 'Contents/Frameworks').mkdir(mode=0o755)
        observed = self.inspect()
        self.assertEqual(observed['files'][name], {'directory': True})
        self.assertEqual(observed['files']['Contents/Frameworks'], {'directory': True})
        (self.root / 'Contents/unexpected-empty-directory').mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_executable_or_license_changes_are_rejected(self):
        for name, data in [('Contents/MacOS/lurker', image(b'different code')), ('Contents/Resources/LICENSE.txt', b'changed license')]:
            with self.subTest(name=name):
                path = self.root / name
                before = path.read_bytes()
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    self.inspect()
                path.write_bytes(before)

    def test_signed_tree_cannot_inherit_private_or_executable_notice_modes(self):
        name = 'Contents/Resources/backend-licenses/cryfs/conan.lock'
        path = self.put(name, b'bound notice')
        self.expected[name] = tree_files(self.root)[name]
        self.assertTrue(self.inspect()['valid'])
        for mode in (0o600, 0o640, 0o755):
            path.chmod(mode)
            self.expected[name]['mode'] = mode
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'permissions.*conan.lock'):
                self.inspect()

    def test_extra_files_links_and_unsafe_modes_are_rejected(self):
        extra = self.put('Contents/Resources/unplanned.txt', b'extra')
        with self.assertRaises(ValueError):
            self.inspect()
        extra.unlink()
        path = self.root / 'Contents/Resources/LICENSE.txt'
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            self.inspect()
        path.chmod(0o644)
        path.unlink()
        path.symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):
            self.inspect()

    def test_internal_links_are_bound_and_cycles_or_hardlinks_are_rejected(self):
        link = self.root / 'Contents/Resources/license-alias'
        link.symlink_to('LICENSE.txt')
        self.expected['Contents/Resources/license-alias'] = {'symlink': 'LICENSE.txt'}
        self.assertTrue(self.inspect()['valid'])
        link.unlink()
        link.symlink_to('license-alias')
        with self.assertRaises(ValueError):
            self.inspect()
        link.unlink()
        import os
        os.link(self.root / 'Contents/Resources/LICENSE.txt', link)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_identity_and_generated_permissions_are_checked(self):
        path = self.root / 'Contents/Info.plist'
        info = plistlib.loads(path.read_bytes())
        info['CFBundleIdentifier'] = 'unplanned.app'
        path.write_bytes(plistlib.dumps(info))
        with self.assertRaises(ValueError):
            self.inspect()
        info['CFBundleIdentifier'] = 'org.lurker.desktop'
        path.write_bytes(plistlib.dumps(info))
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_minimum_system_metadata_cannot_understate_a_compiled_deployment_target(self):
        path = self.root / 'Contents/Info.plist'
        info = plistlib.loads(path.read_bytes())
        info['LSMinimumSystemVersion'] = '25.0'
        path.write_bytes(plistlib.dumps(info))
        with self.assertRaises(ValueError):
            self.inspect()

    def test_only_the_matching_helper_can_link_each_external_fuse_library(self):
        native = '/usr/local/lib/libfuse.2.dylib'
        fuset = '/usr/local/lib/libfuse-t.dylib'
        guardian = '/usr/local/lib/libfuse3.4.dylib'
        for helper, expected in [('lurker-veracrypt', native), ('cryfs', fuset), ('gocryptfs', None),
                                 ('lurker-cryptomator', None), ('lklfuse-macfuse', guardian),
                                 ('fuse-exfat-macfuse', native)]:
            for library in (None, native, fuset, guardian):
                with self.subTest(helper=helper, library=library):
                    binary = inspect_macho(self.put('sample', image(extra_command=linkage(12, library) if library else b'')))
                    name = 'Contents/Helpers/' + helper
                    if library == expected:
                        linkage_targets(name, binary, {}, {})
                    else:
                        with self.assertRaisesRegex(ValueError, 'external FUSE'):
                            linkage_targets(name, binary, {}, {})

    def test_dependencies_cannot_escape_or_use_developer_paths(self):
        name = 'Contents/Helpers/engine'
        library = 'Contents/Frameworks/libprivate.dylib'
        binary = {'filetype': 2, 'rpaths': [], 'libraries': [{'command': 12, 'current_version': 65536,
                  'compatibility_version': 65536, 'name': '@loader_path/../Frameworks/libprivate.dylib'}]}
        self.assertEqual(linkage_targets(name, binary, {library: {}}, {library: {}})[0]['target'], library)
        for value in ('/opt/homebrew/lib/libprivate.dylib', '@loader_path/../../../outside.dylib', '@rpath/libprivate.dylib'):
            binary['libraries'][0]['name'] = value
            with self.assertRaises(ValueError):
                linkage_targets(name, binary, {library: {}}, {library: {}})

    def test_linked_code_must_match_its_original_dependency_identity(self):
        name = 'Contents/MacOS/lurker'
        path = self.put(name, image(extra_command=linkage(12, '/usr/lib/libSystem.B.dylib')), 0o755)
        self.expected[name]['native'] = inspect_macho(path)
        self.assertTrue(self.inspect()['valid'])
        self.put(name, image(extra_command=linkage(12, '/usr/lib/other.dylib')), 0o755)
        with self.assertRaises(ValueError):
            self.inspect()
