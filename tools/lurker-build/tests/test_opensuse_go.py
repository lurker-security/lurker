from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.engine.opensuse_go import opensuse_go_notices


GOROOT = Path("/usr/lib64/go/1.27")
COMPILER = GOROOT / "bin/go"
NOTICES = Path("/usr/share/doc/packages/go/1.27")
OWNER = "go1.27\t1.27.4\t160100.1.1\tx86_64"


class OpenSuseGoNoticesTests(unittest.TestCase):
    def observe(self, *, goroot=GOROOT, alternative=COMPILER, notice_owner=OWNER,
                sdk_license=False, notice_symlink=False, notices=NOTICES):
        inputs = SimpleNamespace(tools={"go": "/usr/bin/go"}, environment={"PATH": "/usr/bin"}, source="/source")

        def query(argv, environment, source):
            self.assertEqual((environment, source), (inputs.environment, inputs.source))
            if argv == ["/usr/bin/go", "env", "GOROOT"]:
                return str(goroot)
            if argv == ["/usr/bin/alts", "-t", "go"]:
                return str(alternative)
            self.assertIn("-qf", argv)
            if argv[-1] == str(COMPILER):
                return OWNER
            self.assertEqual(argv[-1], str(notices / "LICENSE"))
            return notice_owner

        def samefile(left, right):
            return Path(right) in {left, Path("/usr/bin/alts")}

        listing = SimpleNamespace(stdout=f"{COMPILER}\n{notices}/LICENSE\n/usr/lib64/go/src/LICENSE\n")
        with patch("lurker_build.engine.opensuse_go.subprocess.run", return_value=listing), patch("lurker_build.engine.opensuse_go.query", side_effect=query), patch(
            "lurker_build.engine.opensuse_go.shutil.which", return_value="/usr/bin/go",
        ), patch("lurker_build.engine.opensuse_go.trusted_path"), patch(
            "lurker_build.engine.opensuse_go.sha256_file", return_value="a" * 64,
        ), patch.object(Path, "samefile", samefile), patch.object(
            Path, "is_file", lambda path: path == notices / "LICENSE" or sdk_license and path == goroot / "LICENSE",
        ), patch.object(Path, "exists", return_value=False), patch.object(Path, "is_symlink", return_value=notice_symlink):
            return opensuse_go_notices(inputs)

    def test_relocated_license_belongs_to_the_selected_compiler(self):
        self.assertEqual(self.observe(), {
            "directory": str(NOTICES), "goroot": str(GOROOT),
            "package": OWNER.split("\t"), "files": {"LICENSE": "a" * 64},
        })

    def test_package_file_list_can_relocate_the_license(self):
        path = Path("/usr/share/licenses/go1.27")
        self.assertEqual(self.observe(notices=path)["directory"], str(path))

    def test_self_contained_sdk_uses_its_ordinary_license_location(self):
        self.assertIsNone(self.observe(goroot=Path("/home/lab/go1.27"), sdk_license=True))

    def test_foreign_or_changed_compiler_and_license_are_not_admitted(self):
        for parameters in (
            {"alternative": "/usr/lib64/go/1.26/bin/go"},
            {"notice_owner": OWNER.replace("1.27.4", "1.27.3")},
            {"notice_symlink": True},
        ):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                self.observe(**parameters)
