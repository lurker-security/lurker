import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.formats.deb_package import DEPENDENCIES, PackageProbeTimeout, inspect_deb, main


@unittest.skipUnless(Path("/usr/bin/dpkg-deb").is_file(), "native Debian package tooling is required")
class NativeDebInspectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.image = self.root / "image"
        self.image.mkdir(mode=0o755)
        controls = self.image / "DEBIAN"
        controls.mkdir(mode=0o755)
        depends = ", ".join("libc6 (>= 2.17)" if name == "libc6" else name for name in sorted(DEPENDENCIES)) + ", sudo | pkexec"
        self.control = "Package: lurker\nVersion: 0.1.0\nArchitecture: amd64\nSection: utils\nPriority: optional\nMaintainer: Native fixture\nDepends: " + depends + "\nDescription: Native package protocol fixture\n"
        (controls / "control").write_text(self.control)
        (controls / "control").chmod(0o644)
        self.expected = {}
        for name in ("lurker", "lurker-helper", "lurker-desktop"):
            self.file("usr/lib/lurker/bin/" + name, ("native fixture " + name).encode(), True)
        for name in ("usr/share/applications/io.lurker.desktop.desktop", "usr/share/pixmaps/lurker.png", "usr/lib/lurker/share/lurker/manifest.json"):
            self.file(name, b"fixed integration fixture\n")
        for name in ("lurker", "lurker-desktop"):
            path = "usr/bin/" + name
            target = "../lib/lurker/bin/" + name
            (self.image / path).parent.mkdir(parents=True, exist_ok=True)
            (self.image / path).symlink_to(target)
            self.expected[path] = {"symlink": target}

    def file(self, name, data, executable=False):
        path = self.image / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if executable else 0o644)
        self.expected[name] = {"sha256": hashlib.sha256(data).hexdigest(), "executable": executable}

    def inspect(self):
        package = self.root / "candidate.deb"
        # Match the native wrapper's public payload modes under a private test root.
        for path in [self.image, *self.image.rglob("*")]:
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
        subprocess.run(["/usr/bin/dpkg-deb", "--root-owner-group", "--build", str(self.image), str(package)],
                       capture_output=True, check=True, timeout=30)
        return inspect_deb(package, sha256_file(package), self.expected, "0.1.0", "amd64", self.root / "audit", glibc_floor="2.17")

    def test_native_package_matches_the_staged_private_payload_and_public_entries(self):
        result = self.inspect()
        self.assertTrue(result["valid"])
        self.assertEqual(result["files"], self.expected)
        self.assertEqual(result["package"], "lurker")

    def test_an_unexpected_maintainer_script_is_rejected_before_installation(self):
        script = self.image / "DEBIAN/postinst"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "maintainer scripts"):
            self.inspect()

    def test_modified_payload_is_not_accepted_from_its_package_identity_alone(self):
        (self.image / "usr/lib/lurker/bin/lurker").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "payload differs"):
            self.inspect()

    def test_runtime_dependency_cannot_be_omitted(self):
        (self.image / "DEBIAN/control").write_text(self.control.replace(", libx11-6", ""))
        with self.assertRaisesRegex(ValueError, "runtime dependency"):
            self.inspect()

    def test_foreign_system_payload_cannot_be_admitted(self):
        self.file("etc/unrelated-config", b"unrelated")
        with self.assertRaisesRegex(ValueError, "unrelated system path"):
            self.inspect()

    def test_an_empty_foreign_directory_cannot_bypass_file_inventory_checks(self):
        (self.image / "etc/unrelated-directory").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "unrelated system directory"):
            self.inspect()

    def test_integer_cannot_impersonate_the_expected_executable_boolean(self):
        self.expected["usr/lib/lurker/bin/lurker"]["executable"] = 1
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            self.inspect()

    def test_public_launcher_cannot_be_redirected_by_the_expected_inventory(self):
        self.expected["usr/bin/lurker"] = {"symlink": "../lib/lurker/bin/lurker-helper"}
        with self.assertRaisesRegex(ValueError, "fixed layout"):
            self.inspect()


class InspectionCommandTests(unittest.TestCase):
    def test_fixed_timeout_record_preserves_nested_native_process_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            request = root / "request.json"
            atomic_json(request, dict(package="candidate.deb", sha256="a" * 64, files={}, version="0.1.0",
                                      architecture="amd64", scratch=str(root / "scratch"), glibc_floor="2.17"))
            activity = {"pid": 12345, "signature": "fixed native start", "retained": True, "argv": ["/usr/bin/dpkg-deb"]}
            with patch("lurker_lab.common.formats.deb_package.inspect_deb", side_effect=PackageProbeTimeout(activity)):
                self.assertEqual(main(["--request", str(request), "--output", str(root / "output.json")]), 124)
            self.assertEqual(read_json(root / "output.json"),
                             {"schema": 1, "valid": False, "timed_out": True, "retained": activity})


if __name__ == "__main__":
    unittest.main()
