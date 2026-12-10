from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux_guard import administrator_python, root_directory, root_path


@unittest.skipUnless(sys.platform == 'linux', 'native Linux OS Python paths are required')
class LinuxAdministratorPaths(unittest.TestCase):
    def test_only_the_resolved_root_protected_os_python_is_selected(self):
        selected = Path(administrator_python())
        self.assertEqual(selected, selected.resolve(strict=True))
        self.assertEqual(selected.parent, Path('/usr/bin'))
        self.assertEqual(selected.stat().st_uid, 0)
        self.assertFalse(selected.stat().st_mode & 0o022)

    def test_selected_interpreter_accepts_the_isolated_standard_library_protocol(self):
        selected = administrator_python()
        code = 'import json,sys;print(json.dumps({"executable":sys.executable,"version":list(sys.version_info[:2])}))'
        result = subprocess.run([selected, '-I', '-S', '-B', '-c', code], capture_output=True, timeout=10, check=True)
        actual = json.loads(result.stdout)
        self.assertEqual(actual['executable'], selected)
        self.assertGreaterEqual(actual['version'], [3, 11])
        self.assertEqual(result.stderr, b'')

    def test_user_files_links_and_writable_ancestors_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root/'program'
            file.write_text('inert untrusted tool')
            file.chmod(0o755)
            link = root/'alias'
            link.symlink_to('/usr/bin/python3')
            for value in (file, link, Path('/usr/bin/../bin/python3')):
                with self.subTest(path=str(value)), self.assertRaises(ValueError):
                    root_path(value, single=False)

    def test_root_owned_system_executables_can_explicitly_allow_hard_links(self):
        system_file = Path('/usr/bin/env').resolve(strict=True)
        real_stat = Path.stat

        def native_stat(path, *args, **kwargs):
            observed = real_stat(path, *args, **kwargs)
            if path == system_file:
                fields = list(observed)
                fields[3] = 4
                return os.stat_result(fields)
            return observed

        with patch.object(Path, 'stat', native_stat):
            with self.assertRaisesRegex(ValueError, 'multiple links'):
                root_path(system_file)
            self.assertEqual(root_path(system_file, single=False), system_file)

    def test_creation_refuses_an_unprotected_parent_before_creating_a_child(self):
        with tempfile.TemporaryDirectory() as directory:
            child = Path(directory)/'uncreated'
            with self.assertRaises(ValueError):
                root_directory(child)
            self.assertFalse(child.exists())
