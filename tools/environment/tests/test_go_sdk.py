from dataclasses import replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.go_sdk import GO_MINIMUM, prepare, suitable


GO_VERSION = GO_MINIMUM + ".0" if GO_MINIMUM.count(".") == 1 else GO_MINIMUM
COMPILER = f"go version go{GO_VERSION} linux/amd64"


class GoTests(unittest.TestCase):
    def test_native_version_is_checked_against_builder_minimum(self):
        self.assertTrue(suitable({"exit": 0, "version": COMPILER}))
        self.assertTrue(suitable({"exit": 0, "version": f"go version go{GO_VERSION}-X:nodwarf5 linux/amd64"}))
        self.assertFalse(suitable({"exit": 0, "version": f"go{GO_VERSION}rc1"}))
        self.assertFalse(suitable({"exit": 0, "version": "go version go1.24.9 linux/amd64"}))
        self.assertFalse(suitable({"exit": 1, "version": COMPILER}))

    def test_configured_old_compiler_is_reported_without_replacement(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        host = replace(host, tools={"go": "/configured/go"})
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.go_sdk.observe", return_value={"exit": 0, "version": "go1.24.0"}):
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual(tools, {})
        self.assertEqual(changes, [])
        self.assertEqual(records[0]["status"], "blocked")

    def test_fedora_keeps_native_go_with_matching_rpm_notices(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["fedora"]
        compiler = {"path": "/usr/bin/go", "exit": 0, "version": COMPILER}
        root = {"exit": 0, "version": "/usr/lib/golang"}
        license_record = {"path": "/usr/share/licenses/golang/LICENSE", "sha256": "a" * 64}
        native = {"directory": "/usr/share/licenses/golang", "files": {"LICENSE": license_record}}
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("lurker_lab.environment.go_sdk.resolve_tool", return_value=compiler["path"]),
            patch("lurker_lab.environment.go_sdk.observe", side_effect=lambda path, args, env: compiler if args == ["version"] else root),
            patch("lurker_lab.environment.go_sdk.fedora_go.native_notices", return_value=native) as observe_native,
        ):
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual((tools, changes), ({"go": compiler["path"]}, []))
        self.assertEqual(records[1]["status"], "ready")
        self.assertEqual(records[1]["observed"]["native_notices"], native)
        self.assertEqual(records[1]["observed"]["runtime_license"], license_record)
        observe_native.assert_called_with(compiler["path"], root["version"])

    def test_fedora_blocks_configured_native_go_with_unmatched_notices(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["fedora"]
        compiler = {"path": "/usr/bin/go", "exit": 0, "version": COMPILER}
        root = {"exit": 0, "version": "/usr/lib/golang"}
        host = replace(host, tools={"go": compiler["path"]})
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("lurker_lab.environment.go_sdk.resolve_tool", return_value=compiler["path"]),
            patch("lurker_lab.environment.go_sdk.observe", side_effect=lambda path, args, env: compiler if args == ["version"] else root),
            patch("lurker_lab.environment.go_sdk.fedora_go.native_notices", side_effect=ValueError("unmatched RPM")),
        ):
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual((tools, changes), ({"go": compiler["path"]}, []))
        self.assertEqual(records[1]["status"], "blocked")
        self.assertEqual(records[1]["observed"]["runtime_license_problem"], "unmatched RPM")

    def test_gentoo_preserves_an_explicit_compiler_and_license_override(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["gentoo"]
        host = replace(host, tools={"go": "/configured/go"})
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("lurker_lab.environment.go_sdk.resolve_tool", return_value="/configured/go"),
            patch("lurker_lab.environment.go_sdk.observe", return_value={
                "path": "/configured/go", "exit": 0, "version": COMPILER}) as probe,
        ):
            notice = Path(directory)/"LICENSE"
            notice.write_text("Operator-selected Go runtime license\n")
            with patch.dict(os.environ, {"LURKER_GO_LICENSE_DIR": directory}):
                tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
                self.assertEqual((tools, changes), ({"go": "/configured/go"}, []))
                self.assertEqual(records[1]["status"], "ready")
                self.assertEqual(records[1]["observed"]["runtime_license"]["path"], str(notice))
                notice.unlink()
                tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
                self.assertEqual((tools, changes), ({"go": "/configured/go"}, []))
                self.assertEqual(records[1]["status"], "blocked")
            self.assertTrue(all(call.args[1] == ["version"] for call in probe.call_args_list))


if __name__ == "__main__":
    unittest.main()
