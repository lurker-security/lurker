import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.environment.uv_sdk import install_uv


class UVTests(unittest.TestCase):
    def test_only_native_entry_points_are_extracted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wheel = root / "input.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("uv-1.0.0.data/scripts/uv", b"native uv")
                archive.writestr("uv-1.0.0.data/scripts/uvx", b"native uvx")
                archive.writestr("../../outside", b"untrusted")
            source = {"version": "1.0.0", "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()}
            with patch("lurker_lab.environment.uv_sdk.fetch_pinned", return_value=wheel):
                path = Path(install_uv(source, root))
            self.assertEqual(path.read_bytes(), b"native uv")
            self.assertEqual({item.name for item in path.parent.iterdir()}, {"uv", "uvx", "source.json"})
            self.assertFalse((root.parent / "outside").exists())
            with patch("lurker_lab.environment.uv_sdk.fetch_pinned", return_value=wheel):
                self.assertEqual(install_uv(source, root), str(path))
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "differs"):
                    install_uv(source, root)

    def test_incomplete_wheel_cannot_publish_an_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wheel = root / "input.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("uv-1.0.0.data/scripts/uv", b"native uv")
            with patch("lurker_lab.environment.uv_sdk.fetch_pinned", return_value=wheel):
                with self.assertRaisesRegex(ValueError, "unique bounded"):
                    install_uv({"version": "1.0.0"}, root)
            self.assertFalse((root / "sdks/uv/1.0.0").exists())


if __name__ == "__main__":
    unittest.main()
