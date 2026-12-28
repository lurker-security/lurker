"""Exercise NetBSD provider staging without executing native binaries."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


SCRIPT = Path(__file__).resolve().parents[2] / "src/packaging/stage-unix.py"
spec = importlib.util.spec_from_file_location("unix_stager", SCRIPT)
stager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stager)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class NetBSDProviderStageTests(unittest.TestCase):
    def test_package_builder_pins_and_probes_the_cryfs_sync_patch(self):
        script = SCRIPT.parents[1] / "backends/build-netbsd-fuse-prerequisite.py"
        spec = importlib.util.spec_from_file_location("netbsd_provider_builder", script)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        self.assertEqual(builder.DEPENDENCIES, SCRIPT.parents[1] / "lurker_build/common/dependencies")
        self.assertIn("refuse_cryfs_sync_version", builder.FEATURES["librefuse.so.2"])
        self.assertEqual(builder.VERSIONS["refuse_cryfs_sync_version"], 1)
        self.assertIn(builder.CRYFS_PATCH, builder.PATCHES)
        self.assertEqual(digest(builder.CRYFS_PATCH.read_bytes()), builder.FUSE["patches"]["cryfs-sync.patch"])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.prefix = self.root / "prefix"
        for directory in ("libexec/lurker", "share/lurker/licenses", "share/lurker/provenance"):
            (self.prefix / directory).mkdir(parents=True)
        self.provider = self.root / "provider"
        self.src = self.provider / "source/lib/provider.c"
        self.src.parent.mkdir(parents=True)
        self.src.write_bytes(b"/* copyright */ patched")
        (self.src.parent / "unlisted").write_text("excluded")
        patches = {"fuse-access.patch": b"access", "perfuse-private.patch": b"relay", "cryfs-sync.patch": b"sync"}
        self.recipe = {"revision": "a" * 40, "sources": {"lib/provider.c": digest(b"original")},
                       "patched": {"lib/provider.c": digest(b"access only")},
                       "cryfs_patched": {"lib/provider.c": stager.digest(self.src)},
                       "relay_sources": {}, "relay_patched": {},
                       "patches": {name: digest(data) for name, data in patches.items()}}
        self.checkout = {"lurker/native/netbsd/" + name: data for name, data in patches.items()}
        self.checkout["tools/lurker-build/src/lurker_build/common/dependencies/netbsd-fuse.json"] = json.dumps(self.recipe).encode()
        self.source = Mock()
        self.source.read.side_effect = self.checkout.__getitem__
        self.source.constant.return_value = {"abi": 1}
        elf = b"\x7fELF" + bytes(64)
        for name in stager.NETBSD_LIBS | {"perfused"}:
            (self.provider / name).write_bytes(elf)
        manifest = {"kind": "netbsd-private-fuse", "release": stager.platform.release(), "os": "NetBSD",
                    "architecture": stager.platform.machine(), "upstream_commit": self.recipe["revision"],
                    "features": self.source.constant.return_value, "original_sources": self.recipe["sources"],
                    "patched_sources": self.recipe["patched"] | self.recipe["cryfs_patched"],
                    "patch_sha256": digest(b"access"), "cryfs_patch_sha256": digest(b"sync"),
                    "relay_patch_sha256": digest(b"relay"), "perfused_sha256": digest(elf),
                    "libraries": {name: digest(elf) for name in stager.NETBSD_LIBS}}
        (self.provider / "manifest.json").write_text(json.dumps(manifest))

    def test_stage_includes_only_checked_sources_and_all_committed_patches(self):
        stager.stage_netbsd_providers(self.prefix, self.provider, self.source)
        root = self.prefix / "share/lurker/sources/netbsd-fuse"
        expected = self.recipe["patched"] | self.recipe["cryfs_patched"] | self.recipe["patches"]
        self.assertEqual({str(path.relative_to(root)): stager.digest(path)
                          for path in root.rglob("*") if path.is_file()}, expected)

    def test_changed_source_is_rejected(self):
        self.src.write_bytes(b"edited")
        with self.assertRaisesRegex(ValueError, "source digest"):
            stager.stage_netbsd_providers(self.prefix, self.provider, self.source)

    def test_changed_relay_patch_is_rejected(self):
        self.checkout["lurker/native/netbsd/perfuse-private.patch"] = b"changed"
        with self.assertRaisesRegex(ValueError, "provider patch"):
            stager.stage_netbsd_providers(self.prefix, self.provider, self.source)

    def test_changed_cryfs_sync_patch_is_rejected(self):
        self.checkout["lurker/native/netbsd/cryfs-sync.patch"] = b"changed"
        with self.assertRaisesRegex(ValueError, "provider patch"):
            stager.stage_netbsd_providers(self.prefix, self.provider, self.source)

    def test_access_only_provider_is_rejected(self):
        path = self.provider / "manifest.json"
        metadata = json.loads(path.read_bytes())
        metadata["patched_sources"] = self.recipe["patched"]
        path.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "package recipe"):
            stager.stage_netbsd_providers(self.prefix, self.provider, self.source)
