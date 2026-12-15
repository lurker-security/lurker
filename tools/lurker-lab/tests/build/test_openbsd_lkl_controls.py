"""OpenBSD component tools can be checked without a native LKL build."""

import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / "checks/openbsd" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NativeControls(unittest.TestCase):
    def setUp(self):
        self.controls = load_tool("run-controls")
        self.flush = load_tool("build-flush-host")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.library = self.root / "tools/lkl/liblkl.a"
        self.library.parent.mkdir(parents=True)
        self.library.write_bytes(b"baseline")
        self.output = self.root / "out"
        self.args = ["--baseline", str(self.root), "--library-sha256", self.controls.sha(self.library),
                     "--output", str(self.output)]
        self.enterContext(patch("platform.system", return_value="OpenBSD"))
        self.enterContext(patch("platform.machine", return_value="amd64"))
        self.enterContext(patch("os.getuid", return_value=2001))
        self.enterContext(patch("os.geteuid", return_value=2001))

    def test_checkout_inputs(self):
        self.assertTrue(self.controls.CONTROLLER.is_file())
        self.assertEqual(self.controls.NATIVE, self.flush.NATIVE)
        self.assertEqual(self.flush.sha(self.flush.NATIVE / "flush.patch"), self.flush.PATCH)
        for name in (*self.controls.CONTROLS, "flush-codec"):
            self.assertTrue((self.controls.NATIVE / (name + "-control.c")).is_file())

    def assert_rejected(self, tool, args, reason):
        with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as stopped:
            tool.main(self.args + args)
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn(reason, errors.getvalue())
        self.assertFalse(self.output.exists())

    def test_changed_library_rejected_before_build(self):
        self.library.write_bytes(b"changed")
        self.assert_rejected(self.flush, [], "Baseline liblkl.a")
        self.assert_rejected(self.controls, ["--controls", "caller"], "Baseline liblkl.a")

    def test_rejects_elevated_identity_and_invalid_controls(self):
        with patch("os.geteuid", return_value=0):
            self.assert_rejected(self.flush, [], "unprivileged")
            self.assert_rejected(self.controls, ["--controls", "caller"], "unprivileged")
        self.assert_rejected(self.controls, ["--controls", "../caller"], "known control")
        with patch("os.getgroups", return_value=[]):
            self.assert_rejected(self.controls, ["--controls", "credential"], "supplementary group")

    def test_compile_failure_is_a_failed_command(self):
        failure = {"compile_returncode": 1}
        with patch.object(self.controls, "sha", return_value=self.args[3]), \
                patch.object(self.controls, "run_control", return_value=failure), \
                patch("subprocess.check_output", return_value="unchanged"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.controls.main(self.args + ["--controls", "disk"]), 1)
        self.assertIn('"status": "failed"', (self.output / "result.json").read_text())

    def test_relink_requires_transport_from_selected_tree(self):
        objects = [self.root / f"host-{n}.o" for n in range(8)] + [self.root / "virtio_blk.o"]
        for obj in objects:
            obj.touch()
        recipe = self.root / ".liblkl-in.o.cmd"
        recipe.write_text("cmd := /usr/bin/ld -r -o target " + " ".join(map(str, objects)))
        self.assertEqual(self.flush.host_objects(self.root), objects)
        recipe.write_text(recipe.read_text().replace("virtio_blk.o", "host-0.o"))
        with self.assertRaisesRegex(RuntimeError, "host objects"):
            self.flush.host_objects(self.root)
