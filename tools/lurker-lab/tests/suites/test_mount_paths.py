import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.mount_paths import mount_root_metadata, open_mount_directory


class MountPathControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve()

    def test_held_descriptor_matches_the_opened_directory_and_metadata(self):
        fd=open_mount_directory(str(self.root))
        try:
            self.assertEqual(mount_root_metadata(os.fstat(fd)),mount_root_metadata(self.root.lstat()))
        finally:os.close(fd)

    def test_symlink_in_any_component_or_a_final_regular_file_is_refused(self):
        target=self.root/'target';target.mkdir()
        (target/'child').mkdir()
        link=self.root/'link';link.symlink_to(target,target_is_directory=True)
        file=self.root/'file';file.write_bytes(b'inert')
        for path in (link,link/'child',file):
            with self.subTest(path=path),self.assertRaises(OSError):
                open_mount_directory(str(path))

    def test_relative_normalized_traversal_empty_and_oversized_paths_refuse(self):
        for value in ('relative','',str(self.root)+'/../target',str(self.root)+'/./target',
                      str(self.root)+'//target',str(self.root)+'/', '/'+('x'*4096),'/path\0suffix',None):
            with self.subTest(value=value),self.assertRaises(ValueError):
                open_mount_directory(value)
