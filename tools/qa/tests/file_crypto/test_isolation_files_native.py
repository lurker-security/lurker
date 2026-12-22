"""Opt-in native runtime copies in private login-owned control roots; no chroot yet."""

import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

from lurker_lab.suites.packages.elf_runtime import observe_elf, runtime_manifest
from lurker_lab.suites.file_crypto.isolation_files import copy_runtime_file


@unittest.skipUnless(os.environ.get('LURKER_LAB_FILE_TOOLS'), 'native file tools were not explicitly assigned')
class NativeIsolationFileControls(unittest.TestCase):
    def test_copy_all_selected_native_closures_without_changing_the_original_bytes(self):
        selected = json.loads(Path(os.environ['LURKER_LAB_FILE_TOOLS']).read_text())
        environment = {'PATH': '/usr/bin:/bin:/usr/local/bin:/usr/pkg/bin', 'LC_ALL': 'C', 'LANG': 'C'}
        def query(argv):
            result = subprocess.run(argv, env=environment, capture_output=True, text=True)
            return {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
        records = {}
        for executable in ('/bin/echo', selected['age'], selected['gpg'], selected['openssl']):
            manifest = runtime_manifest(executable, platform.system(), query)
            for record in manifest['files']:
                if record['path'] in records:
                    self.assertEqual(records[record['path']], record)
                records[record['path']] = record
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for path, record in sorted(records.items()):
                    result = copy_runtime_file(descriptor, record, os.getuid())
                    copied = root / path[1:]
                    self.assertEqual(result['sha256'], record['sha256'])
                    self.assertEqual(copied.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(copied.stat().st_nlink, 1)
                    self.assertEqual(copied.stat().st_uid, os.getuid())
                    self.assertEqual(observe_elf(str(copied))['sha256'], record['sha256'])
                    self.assertEqual(observe_elf(record['source']) | {'path': path}, record)
            finally:
                os.close(descriptor)
