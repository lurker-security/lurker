from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.environment import fedora_go


class FedoraGoTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        root = Path(temporary)
        self.goroot = root / "golang"
        self.compiler = self.goroot / "bin/go"
        self.compiler.parent.mkdir(parents=True)
        self.compiler.touch()
        self.selected = root / "go"
        self.selected.symlink_to(self.compiler)
        self.directory = root / "licenses/golang"
        self.directory.mkdir(parents=True)
        self.notice = self.directory / "LICENSE"
        self.notice.write_bytes(b"original Go license\n")
        self.checksum = sha256(self.notice.read_bytes()).hexdigest()
        self.package = ["golang-bin", "1.27.4", "2.fc45", "x86_64",
                        "golang-1.27.4-2.fc45.src.rpm", fedora_go.LICENSE]
        self.license_package = ["golang", *self.package[1:]]
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(fedora_go, "GOROOT", self.goroot))
        stack.enter_context(patch.object(fedora_go, "LICENSE_DIRECTORY", self.directory))
        stack.enter_context(patch.object(fedora_go, "trusted_path"))
        self.owners = stack.enter_context(patch.object(fedora_go, "owner",
            side_effect=lambda path: self.package if path == self.compiler else self.license_package))
        self.rpm = stack.enter_context(patch.object(fedora_go, "rpm", side_effect=self.rpm_rows))

    def rpm_rows(self, *arguments):
        if arguments == ("-q", "--licensefiles", "golang"):
            return [str(self.notice)]
        if arguments == ("-q", "--qf", fedora_go.FILE_FORMAT, "golang"):
            return [f"{self.notice}\t{self.checksum}"]
        raise AssertionError(arguments)

    def test_matches_license_owner_to_selected_compiler_and_header(self):
        result = fedora_go.native_notices(self.selected, self.goroot)
        self.assertEqual(result, {"directory": str(self.directory), "compiler": self.package,
                         "package": self.license_package,
                         "files": {"LICENSE": {"path": str(self.notice), "sha256": self.checksum}}})

    def test_rejects_other_sdk_before_querying_native_packages(self):
        with self.assertRaisesRegex(ValueError, "Fedora RPM GOROOT"):
            fedora_go.native_notices(self.selected, self.directory)
        self.owners.assert_not_called()
        self.rpm.assert_not_called()

    def test_rejects_notice_from_different_release(self):
        self.license_package[2] = "3.fc45"
        self.license_package[4] = "golang-1.27.4-3.fc45.src.rpm"
        with self.assertRaisesRegex(ValueError, "outside the matching"):
            fedora_go.native_notices(self.selected, self.goroot)

    def test_rejects_replaced_license_content(self):
        self.notice.write_bytes(b"replacement Go license\n")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            fedora_go.native_notices(self.selected, self.goroot)

    def test_rejects_undeclared_notice_in_the_same_directory(self):
        (self.directory / "PATENTS").write_bytes(b"not in the RPM\n")
        with self.assertRaisesRegex(ValueError, "outside the matching"):
            fedora_go.native_notices(self.selected, self.goroot)


if __name__ == "__main__":
    unittest.main()
