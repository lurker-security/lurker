"""Run the Y05 command parser with only the files sent to the worker."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import lurker_lab
from lurker_lab.common.assets import ASSETS, source_path
from lurker_lab.suites.dragonfly.dragonfly_go_replacement import SCRIPTS


class DragonFlyReplacementAssets(unittest.TestCase):
    def test_isolated_recovery_requires_an_installed_package(self):
        prefix = '_assets/dragonfly-platform/gocryptfs/'
        assets = {name.removeprefix(prefix) for name in ASSETS if name.startswith(prefix)}
        self.assertEqual(assets, {'recovery.py', 'installed_product.py'})
        self.assertEqual(set(SCRIPTS), assets)
        package = Path(lurker_lab.__file__).parent
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in SCRIPTS:
                (root / name).write_bytes(source_path(package, prefix + name).read_bytes())
            # Simulate the login user for the argument parser.
            script = """import os, runpy, sys
os.getuid = os.geteuid = lambda: 1001
sys.path.insert(0, '.')
runpy.run_path('recovery.py', run_name='__main__')
"""
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script],
                                    cwd=root, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('--product-prefix', result.stderr)
