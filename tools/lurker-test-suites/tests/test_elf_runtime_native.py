"""Opt-in read-only native ELF and loader-closure controls for E11."""

import json
import os
from pathlib import Path
import platform
import subprocess
import unittest

from lurker_lab.suites.packages.elf_runtime import observe_elf, runtime_manifest


@unittest.skipUnless(os.environ.get('LURKER_LAB_FILE_TOOLS'), 'native file tools were not explicitly assigned')
class NativeELFRuntimeControls(unittest.TestCase):
    def test_real_native_closures_preserve_program_library_and_interpreter_bytes(self):
        selected = json.loads(Path(os.environ['LURKER_LAB_FILE_TOOLS']).read_text())
        self.assertEqual(set(selected), {'age', 'age-keygen', 'gpg', 'openssl', 'library'})
        environment = {'PATH': '/usr/bin:/bin:/usr/local/bin:/usr/pkg/bin', 'LC_ALL': 'C', 'LANG': 'C'}
        def query(argv):
            result = subprocess.run(argv, env=environment, capture_output=True, text=True)
            return {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
        for executable in ('/bin/echo', selected['age'], selected['gpg'], selected['openssl']):
            with self.subTest(executable=executable):
                original = observe_elf(executable)
                manifest = runtime_manifest(executable, platform.system(), query)
                self.assertEqual(original, observe_elf(executable))
                self.assertEqual(manifest['entry'], executable)
                self.assertGreaterEqual(len(manifest['files']), 1)
                self.assertEqual(len({item['path'] for item in manifest['files']}), len(manifest['files']))
                for item in manifest['files']:
                    self.assertEqual(item, observe_elf(item['source']) | {'path': item['path']})
                interpreter = original['elf']['interpreter']
                if interpreter is not None:
                    self.assertIn(interpreter, {item['path'] for item in manifest['files']})
                    self.assertIsNotNone(manifest['loader_output_sha256'])
                else:
                    self.assertIsNone(manifest['loader_output_sha256'])
