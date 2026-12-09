import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.macos_ufs_rename import DATA, macos_ufs_rename_recipe, renamed_payload


class MacUfsRenameControls(unittest.TestCase):
    def test_positive_case_and_policy_block_have_distinct_scope_keys(self):
        positive = macos_ufs_rename_recipe()
        negative = macos_ufs_rename_recipe(negative=True)
        self.assertEqual(positive['key'].split('/')[2:6], ['veracrypt', 'ufs2', 'inner', 'file'])
        self.assertEqual(positive['key'].split('/')[-1], 'same-parent')
        self.assertEqual(negative['key'].split('/')[-1], 'negative-policy-blocked')
        self.assertFalse(positive['parameters']['negative'])

    def test_same_parent_rename_preserves_inode_and_bytes_on_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            mount = Path(directory).resolve()
            device = mount.stat().st_dev
            first = renamed_payload(str(mount), device, prepare=True)
            self.assertEqual(first, renamed_payload(str(mount), device))
            self.assertEqual(first['payload_sha256'], hashlib.sha256(DATA).hexdigest())
            self.assertEqual([path.name for path in mount.iterdir()], ['after-rename'])

    def test_foreign_mount_identity_is_rejected_before_any_change(self):
        with tempfile.TemporaryDirectory() as directory:
            mount = Path(directory).resolve()
            with self.assertRaisesRegex(ValueError, 'admitted UFS2 mount'):
                renamed_payload(str(mount), mount.stat().st_dev + 1, prepare=True)
            self.assertFalse(list(mount.iterdir()))

    def test_accepts_only_the_matching_native_companion_and_observes_its_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            mount = Path(directory).resolve()
            device = mount.stat().st_dev
            renamed_payload(str(mount), device, prepare=True)
            metadata = bytes.fromhex('0005160700020000') + b'fixture'
            companion = mount / 'after-rename/._contents.txt'
            companion.write_bytes(metadata)
            self.assertEqual(renamed_payload(str(mount), device)['appledouble'],
                             {'bytes': len(metadata), 'sha256': hashlib.sha256(metadata).hexdigest()})
            companion.write_bytes(b'wrong AppleDouble header')
            with self.assertRaisesRegex(ValueError, 'AppleDouble v2'):
                renamed_payload(str(mount), device)
            companion.unlink()
            (mount / 'after-rename/._unrelated').write_bytes(metadata)
            with self.assertRaisesRegex(ValueError, 'unexpected payload inventory'):
                renamed_payload(str(mount), device)
