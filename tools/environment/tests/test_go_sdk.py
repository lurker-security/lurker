from dataclasses import replace
import hashlib
import os
from pathlib import Path
import io
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.downloads import extract_sdk
from lurker_lab.common.source import private_directory
from lurker_lab.environment.go_sdk import GO_MINIMUM, prepare, suitable


GO_VERSION = GO_MINIMUM + ".0" if GO_MINIMUM.count(".") == 1 else GO_MINIMUM
COMPILER = f"go version go{GO_VERSION} linux/amd64"


class GoTests(unittest.TestCase):
    def test_verified_completed_extraction_can_finish_after_an_interruption(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        host = replace(host, tools={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "go.tar.gz"
            binary = f"#!/bin/sh\necho '{COMPILER}'\n".encode()
            with tarfile.open(archive, "w:gz") as output:
                member = tarfile.TarInfo("go/bin/go")
                member.size, member.mode = len(binary), 0o755
                output.addfile(member, io.BytesIO(binary))
            parent = private_directory(root / "cache/sdks/go")
            extract_sdk(archive, parent / GO_VERSION)
            with patch("lurker_lab.environment.go_sdk.resolve_tool", return_value=None), \
                 patch("lurker_lab.environment.go_sdk.go_input", return_value={"version": GO_VERSION}), \
                 patch("lurker_lab.environment.go_sdk.fetch_pinned", return_value=archive):
                tools, changes, records = prepare(host, SimpleNamespace(uid=1401), {}, root / "cache", root, apply=True)
                self.assertEqual(records[0]["status"], "ready")
                self.assertEqual(len(changes), 1)
                self.assertEqual(Path(tools["go"]).read_bytes(), binary)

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
             patch("lurker_lab.environment.go_sdk.observe", return_value={"exit": 0, "version": "go1.24.0"}), \
             patch("lurker_lab.environment.go_sdk.go_input") as resolve:
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual(tools, {})
        self.assertEqual(changes, [])
        self.assertEqual(records[0]["status"], "blocked")
        resolve.assert_not_called()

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
            patch("lurker_lab.environment.go_sdk.go_input") as resolve,
        ):
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual((tools, changes), ({"go": compiler["path"]}, []))
        self.assertEqual(records[1]["status"], "ready")
        self.assertEqual(records[1]["observed"]["native_notices"], native)
        self.assertEqual(records[1]["observed"]["runtime_license"], license_record)
        observe_native.assert_called_with(compiler["path"], root["version"])
        resolve.assert_not_called()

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
            patch("lurker_lab.environment.go_sdk.go_input") as resolve,
        ):
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual((tools, changes), ({"go": compiler["path"]}, []))
        self.assertEqual(records[1]["status"], "blocked")
        self.assertEqual(records[1]["observed"]["runtime_license_problem"], "unmatched RPM")
        resolve.assert_not_called()

    def test_gentoo_keeps_the_same_verified_compiler_and_license_on_a_repeat(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["gentoo"]
        identity = SimpleNamespace(uid=1401)
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            root = Path(directory)
            archive = root / "go.tar.gz"
            native = root / "native"
            (native / "bin").mkdir(parents=True)
            binary = (
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                f"  version) echo '{COMPILER}';;\n"
                "  env) cd \"$(dirname \"$0\")/..\" && pwd;;\n"
                "esac\n"
            ).encode()
            executable = native / "bin/go"
            executable.write_bytes(binary)
            executable.chmod(0o755)
            license_text = b"Go SDK license\n"
            with tarfile.open(archive, "w:gz") as output:
                for name, data, mode in (("go/bin/go", binary, 0o755), ("go/LICENSE", license_text, 0o644)):
                    member = tarfile.TarInfo(name)
                    member.size, member.mode = len(data), mode
                    output.addfile(member, io.BytesIO(data))
            with (
                patch("lurker_lab.environment.go_sdk.resolve_tool", return_value=str(executable)),
                patch("lurker_lab.environment.go_sdk.go_input", return_value={"version": GO_VERSION}) as resolve,
                patch("lurker_lab.environment.go_sdk.fetch_pinned", return_value=archive),
            ):
                tools, changes, records = prepare(host, identity, {}, root/"cache", root, apply=True)
                repeat_tools, repeat_changes, repeat_records = prepare(host, identity, {}, root/"cache", root, apply=True)
                with patch("lurker_lab.environment.go_sdk.GO_MINIMUM", "99.0"):
                    _, _, stale = prepare(host, identity, {}, root / "cache", root, apply=False)
                    self.assertEqual(stale[0]["status"], "blocked")
                resolve.assert_called_once_with(identity)
            self.assertEqual((len(changes), repeat_changes), (1, []))
            self.assertEqual((repeat_tools, repeat_records), (tools, records))
            destination = root / "cache/sdks/go" / GO_VERSION
            self.assertEqual(tools["go"], str(destination/"bin/go"))
            self.assertEqual(records[1]["observed"]["runtime_license"],
                             {"path": str(destination/"LICENSE"), "sha256": hashlib.sha256(license_text).hexdigest()})

    def test_gentoo_preserves_an_explicit_compiler_and_license_override(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["gentoo"]
        host = replace(host, tools={"go": "/configured/go"})
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("lurker_lab.environment.go_sdk.resolve_tool", return_value="/configured/go"),
            patch("lurker_lab.environment.go_sdk.observe", return_value={
                "path": "/configured/go", "exit": 0, "version": COMPILER}) as probe,
            patch("lurker_lab.environment.go_sdk.go_input") as resolve,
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
            resolve.assert_not_called()
            self.assertTrue(all(call.args[1] == ["version"] for call in probe.call_args_list))


if __name__ == "__main__":
    unittest.main()
