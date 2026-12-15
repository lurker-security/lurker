import unittest

from lurker_lab.suites.linux.linux_process_fds import linux_fdinfo


class NativeDescriptorMetadataControls(unittest.TestCase):
    def test_octal_access_flags_and_exact_native_inode_and_mount_are_projected_without_other_fields(self):
        raw=b'pos:\t0\nflags:\t02100002\nmnt_id:\t29\nino:\t73\nlock:\tprivate-unpublished-information\n'
        self.assertEqual(linux_fdinfo(raw,73),{'flags':int('02100002',8),'mount_id':29})

    def test_wrong_inode_missing_fields_duplicate_flags_or_invalid_octal_refuse(self):
        base=b'flags:\t02100002\nmnt_id:\t29\nino:\t73\n'
        for raw in (base.replace(b'73',b'74'),base.replace(b'mnt_id:\t29\n',b''),base+b'flags:\t0\n',
                    base.replace(b'02100002',b'02100008'),base.replace(b'mnt_id:\t29',b'mnt_id:\t0'),b'x'*16385):
            with self.assertRaises(ValueError):linux_fdinfo(raw,73)
