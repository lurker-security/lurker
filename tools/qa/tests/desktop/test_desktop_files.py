"""Check S10 with inert files and a scripted form."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.desktop import desktop_files as files
from lurker_lab.suites.desktop.desktop_recipe import desktop_controls_recipe
from lurker_lab.suites.desktop.screenshots import image_names
from lurker_lab.suites.planning.groups import case_group


class Form:
    def __init__(self):
        self.action = 133
        self.fields = {}
        self.requests = []
        self.rows = []
        self.restored = files.SAMPLE

    def field(self, y, value):
        self.rows.append(y)
        self.fields[y] = value

    def click(self, x, y):
        if x == 80:
            self.action = y
            return
        if (x, y) != (1004, 780):
            raise ValueError('unexpected control')
        self.requests.append(self.action)
        if self.action == 133:
            if self.fields[555] != self.fields[613] or Path(self.fields[439]).read_bytes() != files.SAMPLE:
                raise ValueError('invalid encryption form')
            self.secret = self.fields[555]
            atomic_bytes(Path(self.fields[497]), b'age-encryption.org/v1\nsample')
        elif self.action == 171:
            if self.fields[555] != self.secret or Path(self.fields[439]).read_bytes() != b'age-encryption.org/v1\nsample':
                raise ValueError('invalid decryption form')
            atomic_bytes(Path(self.fields[497]), self.restored)
        else:
            data = bytes(32) if self.action == 289 else b'AGE-SECRET-KEY-INERT'
            row = 222 if self.action == 289 else 297
            atomic_bytes(Path(self.fields[row]), data)

    def dismiss(self):
        self.fields.clear()


class DesktopFilesTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory())).resolve() / 'payload'
        self.form = Form()
        self.completed = []
        self.enterContext(patch.object(files.time, 'sleep'))

    def test_each_host_has_file_actions_and_only_empty_form_images(self):
        for host in HOST_IDS:
            for workflow, checks in files.WORKFLOWS.items():
                recipe = desktop_controls_recipe(host, workflow=workflow)
                self.assertEqual(recipe['id'], 'S10')
                self.assertEqual(case_group(recipe['key']), 'desktop-features')
                self.assertEqual(list(image_names(recipe)), [] if host == 'macos' else ['file-form'])
                names = [item['id'] for item in recipe['assertions']]
                self.assertEqual([name for name in names if name in checks], list(checks))
                self.assertIn('private-files-removed', names)

    def test_compare_source_and_recovered_bytes(self):
        files.exercise_files(self.form, 'file-round-trip', self.folder, self.completed)
        self.assertEqual(self.form.requests, [133, 171])
        self.assertEqual(self.completed, list(files.WORKFLOWS['file-round-trip']))
        self.assertNotIn(self.form.secret, str(self.completed))

    def test_refuse_changed_output_and_stale_work_directory(self):
        self.form.restored = b'other'
        with self.assertRaises(ValueError):
            files.exercise_files(self.form, 'file-round-trip', self.folder, self.completed)
        self.assertEqual(self.completed, ['private-input', 'encrypted-copy'])
        with self.assertRaises(FileExistsError):
            files.exercise_files(self.form, 'file-round-trip', self.folder, [])
        self.assertEqual(self.form.requests, [133, 171])

    def test_key_generation_is_private(self):
        files.exercise_files(self.form, 'file-credentials', self.folder, self.completed)
        self.assertEqual(self.form.requests, [289, 327])
        self.assertEqual(self.form.rows, [222, 297])
        self.assertEqual(self.completed, list(files.WORKFLOWS['file-credentials']))
        key = self.folder / 'key.bin'
        os.link(key, key.with_name('other'))
        with self.assertRaises(ValueError):
            files.private_file(key)

    def test_existing_destination_stops_before_submit(self):
        with self.assertRaises(ValueError):
            files.submit(self.form, self.folder.parent)
        self.assertEqual(self.form.requests, [])
