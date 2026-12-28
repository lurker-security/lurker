import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

from lurker_build.engine.retire import retire
from lurker_build.common.transport.local import LocalTransport


class CheckoutRetirementTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.checkout = self.parent / "build-test"
        self.checkout.mkdir(mode=0o700)
        (self.checkout / ".git").mkdir()
        (self.checkout / ".git/HEAD").write_text("a" * 40)
        self.original = self.parent / "developer"
        self.original.mkdir()
        self.copy = self.parent / "work/b05/candidate.deb"
        self.copy.parent.mkdir(parents=True)
        self.copy.write_bytes(b"verified")
        self.request = dict(operation=self.checkout.name, product=dict(commit="a" * 40),
                            version="1.0.0", python=sys.executable)
        info = self.checkout.stat()
        self.result = dict(host="debian", checkout_identity=[info.st_dev, info.st_ino],
                           package=dict(sha256=hashlib.sha256(b"verified").hexdigest()))

    def run_cleanup(self):
        class Local(LocalTransport):
            def python(self, interpreter, code, args, timeout):
                self.run([interpreter, "-c", code, *args])

        retire(Local(), self.request, self.parent, self.parent, self.result, 10)

    def test_only_private_checkout_and_identical_duplicate_are_removed(self):
        for _ in range(2):
            self.run_cleanup()
        self.assertTrue(self.original.exists())
        self.assertFalse(self.checkout.exists())
        self.assertFalse(self.copy.exists())

    def test_replaced_checkout_is_retained(self):
        self.checkout.rename(self.parent / "saved")
        self.checkout.symlink_to(self.original)
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            self.run_cleanup()
        self.assertTrue(self.original.exists())
        self.assertTrue(self.copy.exists())
