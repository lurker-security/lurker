import importlib.util
from pathlib import Path
import tarfile
import tempfile
from lurker_build.common.scratch import scratch_root
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("linux_wx", Path(__file__).parents[2] / "src/backends/linux_wx.py")
wx = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wx)


class LinuxWxTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lurker-wx-unit-", dir=scratch_root())
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"; self.source.mkdir()
        (self.source / "code.cpp").write_text("int stable_source;\n")
        (self.source / "configure").write_text("#!/bin/sh\nexit 0\n"); (self.source / "configure").chmod(0o755)
        self.archive = self.root / "source.tar.bz2"
        with tarfile.open(self.archive, "w:bz2") as stream: stream.add(self.source, arcname="wx-source")
        self.pin = mock.patch.object(wx, "SHA256", wx.digest(self.archive)); self.pin.start()
        self.prefix = self.root / "install"; (self.prefix / "lib/wx/config").mkdir(parents=True)
        (self.prefix / "lib/libexample.a").write_bytes(b"static archive bytes")
        (self.prefix / "header.h").write_text("#define BOUND 1\n")
        self.inputs = {"source": "immutable unit input", "compiler": "recorded compiler", "flags": ["minimal"]}

    def tearDown(self):
        self.pin.stop(); self.temporary.cleanup()

    def receipt(self):
        return {"schema": 1, "inputs": self.inputs, "files": wx.inventory(self.prefix)}

    def test_archive_is_the_source_of_truth(self):
        before = wx.verify_source(self.archive, self.source)
        self.assertEqual(before, wx.verify_source(self.archive, self.source))
        (self.source / "code.cpp").write_text("int changed_source;\n")
        with self.assertRaisesRegex(RuntimeError, "differs from verified archive"):
            wx.verify_source(self.archive, self.source)

    def test_archive_tampering_is_rejected(self):
        with self.archive.open("ab") as stream: stream.write(b"mutated cache")
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            wx.verify_source(self.archive, self.source)

    def test_symlink_source_substitution_is_rejected(self):
        outside = self.root / "outside.cpp"; outside.write_bytes((self.source / "code.cpp").read_bytes())
        (self.source / "code.cpp").unlink(); (self.source / "code.cpp").symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "differs from verified archive"):
            wx.verify_source(self.archive, self.source)

    def test_configure_executable_mode_is_bound(self):
        (self.source / "configure").chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "differs from verified archive"):
            wx.verify_source(self.archive, self.source)

    def test_out_of_tree_outputs_are_ignored_but_extra_source_is_not(self):
        original = wx.verify_source(self.archive, self.source)
        build = self.root / "build"; build.mkdir(); (build / "generated.o").write_bytes(b"output")
        self.assertEqual(original, wx.verify_source(self.archive, self.source))
        (self.source / "old-revision.cpp").write_text("unarchived source")
        with self.assertRaisesRegex(RuntimeError, "unarchived/missing files"):
            wx.verify_source(self.archive, self.source)

    def test_changed_compiler_or_configuration_rejects_cache(self):
        receipt = self.receipt()
        for key in ("compiler", "flags", "source"):
            changed = {**self.inputs, key: "changed"}
            with self.assertRaisesRegex(RuntimeError, "source/configuration/compiler changed"):
                wx.validate_receipt(receipt, changed, self.prefix)

    def test_installed_header_or_archive_mutation_rejects_cache(self):
        receipt = self.receipt()
        for path in (self.prefix / "header.h", self.prefix / "lib/libexample.a"):
            original = path.read_bytes(); path.write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "installation headers/static libraries/configuration changed"):
                wx.validate_receipt(receipt, self.inputs, self.prefix)
            path.write_bytes(original)

    def test_extra_installed_file_rejects_cache(self):
        receipt = self.receipt(); (self.prefix / "unexpected.a").write_bytes(b"unrecorded")
        with self.assertRaisesRegex(RuntimeError, "installation headers/static libraries/configuration changed"):
            wx.validate_receipt(receipt, self.inputs, self.prefix)

    def test_installed_symlink_cannot_escape_prefix(self):
        outside = self.root / "outside"; outside.write_text("outside")
        (self.prefix / "escaped").symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "escapes its prefix"):
            wx.inventory(self.prefix)

    def test_release_and_compiler_updates_get_new_prefixes_without_reusing_incomplete_builds(self):
        compiler = {"CC": {"path": "cc", "sha256": "first"}}

        def configure():
            with mock.patch.object(wx.subprocess, "run", side_effect=OSError("stop at configure")) as run:
                with self.assertRaisesRegex(OSError, "stop at configure"):
                    wx.build(self.root, offline=True)
                return run.call_args.kwargs["cwd"]

        with (mock.patch.object(wx.sys, "platform", "linux"),
              mock.patch.object(wx, "compiler_info", return_value=compiler),
              mock.patch.object(wx, "source_tree", return_value=(self.archive, self.source, "tree"))):
            previous = configure()
            with self.assertRaisesRegex(RuntimeError, "Incomplete wx build"):
                wx.build(self.root, offline=True)
            compiler["CC"]["sha256"] = "updated"
            current = configure()
            with mock.patch.object(wx, "SHA256", "new archive"):
                upgraded = configure()
        self.assertEqual(len({previous, current, upgraded}), 3)

    def test_linux_profile_refuses_other_platforms_before_building(self):
        with mock.patch.object(wx.sys, "platform", "darwin"):
            with self.assertRaisesRegex(RuntimeError, "Linux-only"):
                wx.build(self.root / "must-not-exist")
        self.assertFalse((self.root / "must-not-exist").exists())


if __name__ == "__main__":
    unittest.main()
