import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.formats.macos_app import tree_files
from lurker_lab.common.recipes.macos_inputs import ASSETS, constant, snapshot_inputs, verify_veracrypt, verify_folder, verify_cryptomator
from packages.test_mach_o import image


class MacBuildInputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'source'
        self.output = self.root / 'output'
        (self.source / 'tools/lurker-lab/scripts').mkdir(parents=True)
        self.output.mkdir(mode=0o755)

    def put(self, root, name, data):
        path = root / name
        root.mkdir(mode=0o755, parents=True, exist_ok=True)
        current = root
        for part in Path(name).parts[:-1]:
            current = current / part
            current.mkdir(mode=0o755, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
        return path

    def test_literal_reader_resolves_pins_without_executing_the_module(self):
        marker = self.root / 'must-not-exist'
        recipe = self.put(self.source, 'tools/lurker-lab/scripts/recipe.py', (
            "REVISION = 'fixed-revision'\nSOURCES = {'engine': (f'https://example.invalid/{REVISION}', 'digest')}\n"
            "raise RuntimeError('candidate module must never be imported')\n").encode())
        self.assertEqual(constant(recipe, 'SOURCES'), {'engine': ('https://example.invalid/fixed-revision', 'digest')})
        self.assertFalse(marker.exists())
        for text in ("X = __import__('os').getcwd()", "X = f'{__import__(\"os\").getcwd()}'", "X = {'a': 1, 'a': 2}", "X = Y\nY = X"):
            recipe.write_text(text)
            with self.assertRaises(ValueError):
                constant(recipe, 'X')

    def test_veracrypt_bytes_source_and_native_transport_are_bound(self):
        self.put(self.source, 'tools/lurker-lab/scripts/packaging/macos_backend.py', b"VC_REVISION = 'fixed'\nVERACRYPT_PATCHES = ('native.patch',)\nSOURCES = {'engine': (f'https://example.invalid/{VC_REVISION}', 'abc')}\n")
        self.put(self.source, 'lurker/native.patch', b'fixed patch')
        self.put(self.output, 'lurker-veracrypt', b'fixed native engine')
        for name in ('VeraCrypt-LICENSE.txt', 'wxWidgets-LICENSE.txt'):
            self.put(self.output, 'licenses/' + name, b'fixed notice')
        manifest = {'veracrypt_revision': 'fixed', 'source_archives': {'engine': {'url': 'https://example.invalid/fixed', 'sha256': 'abc'}},
                    'patches': {'native.patch': hashlib.sha256(b'fixed patch').hexdigest()}, 'architecture': 'arm64',
                    'fuse_runtime': {'implementation': 'macfuse', 'library': '/usr/local/lib/libfuse.2.dylib'},
                    'external_libraries': ['/usr/local/lib/libfuse.2.dylib'],
                    'artifacts': {'lurker-veracrypt': hashlib.sha256(b'fixed native engine').hexdigest()}}
        self.put(self.output, 'provenance.json', json.dumps(manifest).encode())
        self.assertEqual(verify_veracrypt(self.source, self.output, 'arm64', tree_files(self.output)), manifest)
        self.put(self.output, 'lurker-veracrypt', b'changed engine')
        with self.assertRaises(ValueError):
            verify_veracrypt(self.source, self.output, 'arm64', tree_files(self.output))

    def test_folder_pin_patch_transport_and_license_inventory_are_bound(self):
        self.put(self.source, 'tools/lurker-lab/scripts/backends/build-folder-backends.py', b"PINS = {'gocryptfs': ('https://example.invalid/gocryptfs', 'fixed', 'v1')}\nPATCHES = {}\nPLATFORM_PATCHES = {'Darwin': {}}\nDARWIN_GO_FUSE_PATCH = 'native.patch'\nDARWIN_GO_FUSE = ('https://example.invalid/go-fuse', 'go-fixed')\n")
        self.put(self.source, 'lurker/native.patch', b'fixed patch')
        self.put(self.output, 'gocryptfs', b'engine')
        self.put(self.output, 'licenses/gocryptfs/LICENSE', b'notice')
        manifest = {'source': 'https://example.invalid/gocryptfs', 'revision': 'fixed', 'go_fuse_revision': 'go-fixed',
                    'target': {'GOOS': 'darwin', 'GOARCH': 'arm64'}, 'patches': {'native.patch': hashlib.sha256(b'fixed patch').hexdigest()},
                    'external_libraries': [], 'mount': {'runtime': 'fuse-t', 'transport': 'fskit', 'minimum_os': '26.0'},
                    'sha256': hashlib.sha256(b'engine').hexdigest(), 'license_files': {'LICENSE': hashlib.sha256(b'notice').hexdigest()}}
        self.put(self.output, 'gocryptfs.json', json.dumps(manifest).encode())
        self.assertEqual(verify_folder(self.source, self.output, 'gocryptfs', 'arm64', tree_files(self.output)), manifest)
        self.put(self.output, 'licenses/gocryptfs/UNBOUND', b'unplanned notice')
        with self.assertRaises(ValueError):
            verify_folder(self.source, self.output, 'gocryptfs', 'arm64', tree_files(self.output))

    def test_cryptomator_requires_complete_runtime_and_original_source_bytes(self):
        source = self.source / 'lurker/native/folder/cryptomator'
        lock = {'sha256': {'upstream.jar': 'fixed'}}
        self.put(source, 'dependencies.lock.json', json.dumps(lock).encode())
        names = ['pom.xml', 'src/main/java/module-info.java', 'src/main/java/org/lurker/cryptomator/Main.java']
        for name in names:
            self.put(source, name, b'original source')
            self.put(self.output, 'source/' + name, b'original source')
        for name in ('runtime/bin/java', 'lurker-cryptomator', 'licenses/NOTICE'):
            self.put(self.output, name, b'fixed build input')
        (self.output / 'runtime/empty-config').mkdir(mode=0o755)
        (self.output / 'licenses/NOTICE-alias').symlink_to('NOTICE')
        manifest = {'os': 'Darwin', 'architecture': 'arm64', 'sources': lock, 'fenced_mountpoint_protocol': 1,
                    'mount': {'provider': 'org.cryptomator.frontend.fuse.mount.FuseTMountProvider', 'runtime': 'fuse-t', 'transport': 'fskit', 'minimum_os': '26.0'},
                    'files': {str(path.relative_to(self.output)): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in self.output.rglob('*') if path.is_file()}}
        self.put(self.output, 'manifest.json', json.dumps(manifest).encode())
        self.assertEqual(verify_cryptomator(self.source, self.output, 'arm64', tree_files(self.output, include_empty=True)), manifest)
        self.put(source, 'pom.xml', b'changed source')
        with self.assertRaises(ValueError):
            verify_cryptomator(self.source, self.output, 'arm64', tree_files(self.output))

    def test_snapshot_maps_native_inputs_and_moves_java_sources_and_notices(self):
        assets = {}
        for name in ASSETS:
            self.put(self.source, name, b'fixed integration input')
            assets[name] = hashlib.sha256(b'fixed integration input').hexdigest()
        references = self.root / 'references'
        for product in ('lurker', 'lurker-helper', 'lurker-desktop', 'lurker-cryptomator'):
            self.put(references, product, image()).chmod(0o755)
        vc = self.output / 'release/macos-backends'
        self.put(vc, 'lurker-veracrypt', image()).chmod(0o755)
        self.put(vc, 'provenance.json', b'{}')
        self.put(vc, 'licenses/NOTICE', b'notice')
        folder = self.output / 'release/backends'
        for backend in ('gocryptfs', 'cryfs'):
            self.put(folder, backend, image()).chmod(0o755)
            self.put(folder, backend + '.json', b'{}')
            self.put(folder, 'licenses/' + backend + '/NOTICE', b'notice')
        java = folder / 'cryptomator'
        self.put(java, 'runtime/bin/java', image()).chmod(0o755)
        self.put(java, 'runtime/lib/libjava.dylib', image(filetype=6)).chmod(0o444)
        self.put(java, 'lurker-cryptomator', b'launcher').chmod(0o755)
        for name in ('manifest.json', 'source/pom.xml', 'licenses/NOTICE', 'build-evidence/inputs.json'):
            self.put(java, name, b'bound resource').chmod(0o600)
        (java / 'build-evidence/empty-directory').mkdir(mode=0o755)
        # Provenance checks have separate byte/source controls above. This control
        # checks the app destination map with real tree and Mach-O observations.
        with patch('lurker_lab.common.recipes.macos_inputs.verify_veracrypt', return_value={'artifacts': {'lurker-veracrypt': 'a' * 64}}), \
             patch('lurker_lab.common.recipes.macos_inputs.verify_folder', return_value={'license_files': {'NOTICE': 'b' * 64}}), \
             patch('lurker_lab.common.recipes.macos_inputs.verify_cryptomator', return_value={}):
            result = snapshot_inputs(self.source, self.output, references, 'arm64', 'c' * 40, assets)
        self.assertIn('native', result['files']['Contents/MacOS/lurker'])
        self.assertIn('native', result['files']['Contents/Resources/backends/cryptomator/runtime/bin/java'])
        for name in ('runtime/bin/java', 'lurker-cryptomator'):
            self.assertEqual(result['files']['Contents/Resources/backends/cryptomator/' + name]['mode'], 0o755)
        for name in ('backend-sources/cryptomator/pom.xml', 'backend-licenses/cryptomator/NOTICE',
                     'backend-build-evidence/cryptomator/inputs.json', 'backends/cryptomator/manifest.json',
                     'backends/cryptomator/runtime/lib/libjava.dylib'):
            self.assertEqual(result['files']['Contents/Resources/' + name]['mode'], 0o644)
        self.assertEqual((java / 'source/pom.xml').stat().st_mode & 0o777, 0o600)
        self.assertEqual(result['files']['Contents/Resources/backend-build-evidence/cryptomator/empty-directory'], {'directory': True})
        self.assertNotIn('Contents/Resources/backends/cryptomator/source/pom.xml', result['files'])
        self.put(self.source, 'LICENSE', b'changed source license')
        with self.assertRaises(ValueError):
            snapshot_inputs(self.source, self.output, references, 'arm64', 'c' * 40, assets)
