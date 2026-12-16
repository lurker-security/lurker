import errno
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.macos.macos_ufs_rename import DATA, cross_parent_move, macos_ufs_rename_recipe, renamed_payload


class MacUfsRenameControls(unittest.TestCase):
    def test_positive_and_negative_cases_have_distinct_scope_keys(self):
        positive = macos_ufs_rename_recipe()
        negative = macos_ufs_rename_recipe(negative=True)
        self.assertEqual(positive['key'].split('/')[2:6], ['veracrypt', 'ufs2', 'inner', 'file'])
        self.assertEqual(positive['key'].split('/')[-1], 'same-parent')
        self.assertEqual(negative['key'].split('/')[-1], 'cross-parent-refusal')
        self.assertFalse(positive['parameters']['negative'])
        self.assertNotIn('happy_only', negative['parameters'])
        self.assertTrue(negative['parameters']['negative'])
        self.assertIn('cross-parent-move-refused', [item['id'] for item in negative['assertions']])

    def test_cross_parent_move_requires_the_native_refusal_and_an_empty_target(self):
        def check(name, passed):
            if not passed:
                raise CaseFailed(name)

        for error in (errno.EOPNOTSUPP, errno.EIO, None):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as directory:
                mount = Path(directory).resolve()
                device = mount.stat().st_dev
                original = renamed_payload(str(mount), device, prepare=True)
                case = Mock()
                case.check.side_effect = check
                if error:
                    self.enterContext(patch('os.rename', side_effect=OSError(error, 'native refusal')))
                if error != errno.EOPNOTSUPP:
                    with self.assertRaises(CaseFailed):
                        cross_parent_move(case, str(mount), device, prepare=True)
                else:
                    parent = cross_parent_move(case, str(mount), device, prepare=True)
                    self.assertEqual(original, renamed_payload(str(mount), device))
                    self.assertEqual(parent, cross_parent_move(case, str(mount), device, prepare=False))
                    (mount / 'other-parent/leak').touch()
                    with self.assertRaisesRegex(ValueError, 'empty owned'):
                        cross_parent_move(case, str(mount), device, prepare=False)
                case.add_evidence.assert_called_once()
                self.assertEqual(case.add_evidence.call_args.args[1]['errno'], error)
                self.doCleanups()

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
