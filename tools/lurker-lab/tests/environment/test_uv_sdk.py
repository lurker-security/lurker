import hashlib
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import read_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.uv_sdk import install_uv, prepare


class UVTests(unittest.TestCase):
    def test_existing_bootstrap_python_does_not_start_a_second_install(self):
        host = load_site(Path(__file__).resolve().parents[3] / "common/examples/site.toml").hosts["debian"]
        host = replace(host, tools={"python": sys.executable, "uv": sys.executable})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected, changes, _ = prepare(host, SimpleNamespace(system="Linux"), {}, root, root,
                                           apply=True, select_python=True)
            self.assertEqual(selected, {"uv": sys.executable})
            self.assertEqual(changes, [])
            self.assertEqual(list(root.iterdir()), [])

    def test_missing_python_freezes_catalog_then_reuses_completed_install(self):
        host = load_site(Path(__file__).resolve().parents[3] / "common/examples/site.toml").hosts["debian"]
        identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13", 1401,
                            "/home/test", "fixture", "boot", "/usr/bin/sudo")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "uv"
            script.write_text(f'''#!{sys.executable}
import json,sys
from pathlib import Path
state=Path(__file__).with_suffix('.state')
args=sys.argv[1:]
if args==['--version']: print('uv 0.13.13')
elif args[:2]==['python','find']:
 if state.exists(): print(sys.executable)
 else: sys.exit(1)
elif args[:2]==['python','list']:
 print(json.dumps([{{'key':'cpython-3.15.2-linux-x86_64-gnu','version':'3.15.2','implementation':'cpython','variant':'default'}}]))
elif args[:2]==['python','install']: state.write_text(args[-1])
else: sys.exit(64)
''')
            script.chmod(0o700)
            host = replace(host, tools={"uv": str(script)})
            tools, changes, records = prepare(host, identity, {}, root / "cache", root, apply=True, select_python=True)
            self.assertEqual([step["id"] for step in changes], ["sdk-python"])
            self.assertEqual(script.with_suffix(".state").read_text(), "cpython-3.15.2-linux-x86_64-gnu")
            self.assertEqual(tools["python"], sys.executable)
            self.assertTrue(all(record["status"] == "ready" for record in records))
            step = read_json(root / "sdk-python.json")
            self.assertEqual(len(step["source"]["catalog_sha256"]), 64)
            _, changes, _ = prepare(host, identity, {}, root / "cache", root, apply=True, select_python=True)
            self.assertEqual(changes, [])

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
