"""Check the NetBSD private provider inputs without a native build."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "src/builders/build-netbsd-fuse-prerequisite.py"
spec = importlib.util.spec_from_file_location("netbsd_fuse_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class NetBSDFuseBuildTests(unittest.TestCase):
    def test_release_covers_both_patches_and_every_compiled_source(self):
        sources = builder.SOURCE_SHA256 | builder.FUSE["relay_sources"]
        for path in (builder.PATCH, builder.RELAY_PATCH):
            self.assertEqual(builder.digest(path), builder.FUSE["patches"][path.name])
        self.assertTrue((builder.PATCHED_SHA256 | builder.FUSE["relay_patched"]).keys() <= sources.keys())
        for library, _, files, _ in builder.LIBRARIES:
            self.assertTrue({f"lib/lib{library}/{name}" for name in files} <= sources.keys())
        for name in ("perfused.c", "msg.c", "debug.c"):
            self.assertIn("usr.sbin/perfused/" + name, sources)

    def test_replaced_cache_file_is_rejected_before_compilation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(builder.urllib.request, "urlopen") as fetch:
            first = next(iter(builder.SOURCE_SHA256))
            path = Path(tmp) / builder.REVISION / first
            path.parent.mkdir(parents=True)
            path.write_bytes(b"unexpected source")
            with self.assertRaisesRegex(ValueError, "source cache checksum"):
                builder.acquire(Path(tmp), builder.SOURCE_SHA256)
            fetch.assert_not_called()
