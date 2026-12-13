import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "test-folder-fault.py"
SPEC = importlib.util.spec_from_file_location("folder_fault", SCRIPT)
FAULT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAULT)


class FullBackingTests(unittest.TestCase):
    def test_private_directory_alone_is_never_a_fill_target(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="lurker-folder-fault-") as root:
            backing = Path(root) / "backing"
            backing.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "separate, empty backing mount"):
                FAULT.fixture_backing(Path(root))
            self.assertEqual(list(backing.iterdir()), [])
