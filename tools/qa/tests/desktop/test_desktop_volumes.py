"""Inert native volume records for the X11 desktop row guard."""

from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.desktop.desktop_volumes import bsd_volume_matches, linux_volume_matches


class DesktopVolumeTests(unittest.TestCase):
    claim = {'mountpoint': '/mnt/fixture', 'image': '/private/image'}

    def test_linux_requires_one_matching_writable_mount_and_mapper(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root, 'mapper')
            directory.mkdir()
            mounts = Path(root, 'mountinfo')
            target = Path(root, 'dm-4')
            target.touch()
            link = directory / 'lurker_123'
            chain = {'mount': {'mount_id': '70'}, 'mapper': {'name': link.name, 'path': str(target)}}
            def check(claim=self.claim, current=chain):
                return linux_volume_matches(claim, current, directory=directory, mounts=mounts)
            self.assertTrue(check(None, None))
            link.symlink_to(target)
            self.assertFalse(check(None, None))
            line = f'70 11 0:49 / /mnt/fixture rw,nosuid - btrfs {link} rw'
            mounts.write_text(line)
            self.assertTrue(check())
            for changed in (line.replace('rw,nosuid', 'ro'), line.replace('70 ', '71 '),
                            line.replace(str(link), '/dev/null'), line + '\n' + line.replace('70 ', '71 ')):
                mounts.write_text(changed)
                self.assertFalse(check())
            mounts.write_text(line)
            (directory / 'lurker_other').touch()
            self.assertFalse(check())

    def test_bsd_rejects_failed_listing_or_any_unrelated_row(self):
        row = {'privilege_mode': 'privileged', 'source_path': self.claim['image'],
               'mountpoint': self.claim['mountpoint'], 'readonly': False}
        response = {'ok': True, 'error': None, 'volumes': [row]}
        self.assertTrue(bsd_volume_matches(response, self.claim))
        self.assertFalse(bsd_volume_matches(response, None))
        self.assertTrue(bsd_volume_matches(response | {'volumes': []}, None))
        with self.assertRaises(ValueError):
            bsd_volume_matches(response | {'ok': False}, None)
        for rows in ([], [row, row], [row | {'readonly': True}], [row | {'source_path': '/other'}],
                     [row | {'mountpoint': '/different'}], [row | {'privilege_mode': 'unprivileged'}]):
            self.assertFalse(bsd_volume_matches(response | {'volumes': rows}, self.claim))
