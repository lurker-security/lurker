from copy import deepcopy
import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.build.macos_dmg import distribution_layout, same_attachment, validate_inputs
from lurker_lab.common.recipes.macos_inputs import ASSETS


class MacDistributionAuditControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.assets = {name: hashlib.sha256(b'fixed source input').hexdigest() for name in ASSETS}
        self.request = {'commit': 'a' * 40, 'architecture': 'arm64', 'assets': self.assets}
        files = {'Contents/Resources/LICENSE.txt': {'sha256': self.assets['LICENSE'], 'bytes': 18, 'mode': 0o644}}
        for name in ('lurker-veracrypt', 'gocryptfs', 'cryfs', 'lurker-cryptomator',
                     'lklfuse-macfuse', 'mkfs.xfs', 'mkntfs', 'ntfs2btrfs', 'fuse-exfat-macfuse'):
            files['Contents/Helpers/' + name] = {'native': {}, 'mode': 0o755}
        files['Contents/Resources/backends/cryptomator/runtime/bin/java'] = {'native': {}, 'mode': 0o755}
        for name in ('backend-provenance.json', 'gocryptfs-provenance.json', 'cryfs-provenance.json',
                     'filesystems-provenance.json', 'backend-sources/filesystems/lkl.tar.gz',
                     'backend-sources/filesystems/exfat.tar.gz', 'backend-licenses/filesystems/lkl/COPYING',
                     'backends/cryptomator/manifest.json', 'backends/cryptomator/lurker-cryptomator',
                     'backend-licenses/VeraCrypt-LICENSE.txt', 'backend-licenses/wxWidgets-LICENSE.txt',
                     'backend-licenses/gocryptfs/NOTICE', 'backend-licenses/cryfs/NOTICE', 'backend-licenses/cryptomator/NOTICE'):
            files['Contents/Resources/' + name] = {'sha256': 'b' * 64, 'bytes': 12, 'mode': 0o644}
        self.expected = {'schema': 1, 'source_commit': 'a' * 40, 'architecture': 'arm64', 'assets': self.assets,
                         'backends': ['apfs', 'apple', 'cryfs', 'cryptomator', 'gocryptfs', 'veracrypt'], 'files': files, 'provenance': {}}

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
        return path

    def test_backend_labels_cannot_credit_missing_engines_runtime_or_notices(self):
        validate_inputs(self.expected, self.request)
        for path in list(self.expected['files']):
            value = deepcopy(self.expected)
            del value['files'][path]
            with self.subTest(path=path), self.assertRaises((ValueError, KeyError)):
                validate_inputs(value, self.request)
        changed = deepcopy(self.expected)
        changed['source_commit'] = 'c' * 40
        with self.assertRaises(ValueError):
            validate_inputs(changed, self.request)

    def test_owned_image_requires_exact_path_and_complete_device_identity(self):
        attached = {'devices': [{'device': '/dev/disk12', 'mount': None}, {'device': '/dev/disk12s1', 'mount': '/private/lab/mounted'}]}
        inventory = [{'image': '/private/lab/candidate.dmg', 'devices': attached['devices']}]
        self.assertEqual(same_attachment(inventory, Path('/private/lab/candidate.dmg'), attached), inventory[0])
        for changed in ([], inventory + inventory, [{'image': '/other.dmg', 'devices': attached['devices']}],
                        [{'image': '/private/lab/candidate.dmg', 'devices': attached['devices'][:1]}]):
            with self.assertRaises(ValueError):
                same_attachment(changed, Path('/private/lab/candidate.dmg'), attached)

    def test_distribution_assets_are_bound_and_external_application_link_is_fixed(self):
        (self.root / 'Lurker.app').mkdir(mode=0o755)
        (self.root / 'Applications').symlink_to('/Applications')
        self.put('.DS_Store', b'inert Finder metadata; no semantic layout credit')
        self.put('.background/background.tiff', b'fixed source input')
        self.put('.background/Install Lurker.txt', b'Drag Lurker.app to Applications.\n')
        self.assertEqual(len(distribution_layout(self.root, self.assets)), 3)
        self.put('.background/background.tiff', b'changed background')
        with self.assertRaises(ValueError):
            distribution_layout(self.root, self.assets)
        self.put('.background/background.tiff', b'fixed source input')
        (self.root / 'Applications').unlink()
        (self.root / 'Applications').symlink_to('/unplanned/location')
        with self.assertRaises(ValueError):
            distribution_layout(self.root, self.assets)
