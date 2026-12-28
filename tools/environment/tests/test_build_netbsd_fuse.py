"""Check the NetBSD private provider inputs without a native build."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "src/builders/build-netbsd-fuse-prerequisite.py"
spec = importlib.util.spec_from_file_location("netbsd_fuse_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class NetBSDFuseBuildTests(unittest.TestCase):
    def test_release_covers_all_patches_and_every_compiled_source(self):
        sources = builder.SOURCE_SHA256 | builder.FUSE["relay_sources"]
        self.assertEqual([path.name for path in builder.PATCHES],
                         ["fuse-access.patch", "perfuse-private.patch", "cryfs-sync.patch"])
        for path in builder.PATCHES:
            self.assertEqual(builder.digest(path), builder.FUSE["patches"][path.name])
        self.assertTrue((builder.PATCHED_SHA256 | builder.FUSE["relay_patched"]).keys() <= sources.keys())
        self.assertEqual(set(builder.FUSE["cryfs_patched"]), {"lib/librefuse/refuse.c", "lib/librefuse/fuse_internal.h"})
        for name, sha in builder.FUSE["cryfs_patched"].items():
            self.assertNotEqual(builder.PATCHED_SHA256[name], sha)
        for library, _, files, _ in builder.LIBRARIES:
            self.assertTrue({f"lib/lib{library}/{name}" for name in files} <= sources.keys())
        for name in ("perfused.c", "msg.c", "debug.c"):
            self.assertIn("usr.sbin/perfused/" + name, sources)

    def test_private_probe_requires_both_refuse_markers(self):
        self.assertEqual(builder.FEATURES["librefuse.so.2"], ("refuse_access_policy_version", "refuse_cryfs_sync_version"))
        with tempfile.TemporaryDirectory() as tmp:
            for name, symbols in builder.FEATURES.items():
                source = "".join(f"unsigned int {key}(void) {{ return {builder.VERSIONS[key]}; }}\n" for key in symbols)
                subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-", "-o", str(Path(tmp) / name)],
                               input=source, text=True, check=True, timeout=30)
            result = subprocess.check_output([sys.executable, "-I", "-c", builder.PROBE, tmp,
                                              json.dumps(builder.FEATURES)], text=True, timeout=30)
            self.assertEqual(json.loads(result), builder.VERSIONS)

    def test_replaced_cache_file_is_rejected_before_compilation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(builder.urllib.request, "urlopen") as fetch:
            first = next(iter(builder.SOURCE_SHA256))
            path = Path(tmp) / builder.REVISION / first
            path.parent.mkdir(parents=True)
            path.write_bytes(b"unexpected source")
            with self.assertRaisesRegex(ValueError, "source cache checksum"):
                builder.acquire(Path(tmp), builder.SOURCE_SHA256)
            fetch.assert_not_called()
