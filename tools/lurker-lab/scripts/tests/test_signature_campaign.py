import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(all(shutil.which(name) for name in ("gpg", "gpgv", "gpgconf")), "requires GnuPG")
class SignatureCampaignTests(unittest.TestCase):
    def test_preserve_positive_negative_and_cleanup_exits(self):
        script = Path(__file__).resolve().parents[3] / "qa" / "cases/test-release-signatures.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = [root / "first.deb", root / "second.pkg"]
            for item in inputs:
                item.write_bytes(item.name.encode())
            out = root / "run"
            subprocess.run([sys.executable, "-ISB", script, "--output", out, "--artifact", inputs[0].name, *inputs],
                           check=True, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            result = json.loads((out / "result.json").read_bytes())
            expected = {"inventory": 0, "one-artifact": 0, "altered-artifact": 1,
                        "altered-inventory": 1, "original-reverified": 0}
            self.assertEqual(result["exits"], expected)
            self.assertEqual({path.stem: int(path.read_text()) for path in out.glob("*.exit")},
                             expected | {"sign": 0, "cleanup": 0})
            for item in inputs:
                self.assertEqual(item.read_bytes(), item.name.encode())
