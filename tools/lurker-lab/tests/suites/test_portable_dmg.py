import hashlib
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites import portable_dmg_profile as profile
from test_mach_o import image, linkage
import test_macos_app


def sha(data):
    return hashlib.sha256(data).hexdigest()


class DistributionTests(unittest.TestCase):
    def setUp(self):
        app = test_macos_app.MacAppAuditTests()
        app.setUp()
        self.addCleanup(app.doCleanups)
        self.app = app
        self.root = app.root
        self.enterContext(patch.dict(profile.ASSETS, {"LICENSE": sha(b"fixed source license")}))
        self.enterContext(patch.object(profile, "NOTICES", sha(json_bytes({}))))
        self.enterContext(patch.object(profile, "PRIVATE_FILES", {}))
        go = {"source": "https://github.com/rfjakob/gocryptfs.git", "revision": "756cd453d7afe69fd2a00a7592fd2d9869a6f756",
              "go_fuse_revision": "2d50fff207d78c197869fa492eff3a79bc1d8408", "target": {"GOARCH": "arm64", "GOOS": "darwin"},
              "external_libraries": [], "mount": profile.MOUNT}
        cry = {"source": "https://github.com/cryfs/cryfs.git", "revision": "5d0cc36785d93e12250696a3ffc928042f2e8d61",
               "target": {"machine": "arm64", "os": "Darwin"}, "mount": profile.MOUNT}
        vc = {"architecture": "arm64", "veracrypt_revision": "7afc449f2bc69366e8b67b82ad66201325d318c3",
              "artifacts": {"lurker-veracrypt": sha(b"original")}, "source_archives": {}}
        lock = {"sha256": {"example.jar": sha(b"jar")}}
        java = {"os": "Darwin", "architecture": "arm64", "fenced_mountpoint_protocol": 1, "sources": lock,
                "mount": dict(profile.MOUNT, provider="org.cryptomator.frontend.fuse.mount.FuseTMountProvider"), "files": {}}
        self.records = {"gocryptfs": go, "cryfs": cry, "veracrypt": vc, "cryptomator": java}
        for name, record in self.records.items():
            record.update(schema=1, backend=name, patches={})
            extra = b""
            if name in profile.FUSE:
                runtime, lib = profile.FUSE[name]
                record.update(external_libraries=[lib], fuse_runtime={"library": lib, "implementation": runtime})
                extra = linkage(12, lib)
            if name in ("gocryptfs", "cryfs"):
                notice = "LICENSE" if name == "gocryptfs" else "LICENSE.txt"
                app.put(profile.LICENSES + name + "/" + notice, b"notice")
                record.update(sha256=sha(b"original"), license_files={notice: sha(b"notice")})
            else:
                name = "lurker-" + name
            app.put(profile.HELPERS + name, image(extra_command=extra), 0o755)
        for name in ("runtime/lib/modules", "runtime/release", "mods/lurker-cryptomator-1.0.0.jar", "mods/example.jar",
                     "runtime/bin/java", "runtime/lib/server/libjvm.dylib", "runtime/lib/libjli.dylib", "lurker-cryptomator",
                     "licenses/CRYPTOMATOR-NOTICES.md", "licenses/LURKER-CRYPTOMATOR-AGPL-3.0.txt", "source/dependencies.lock.json"):
            path = profile.CRYPTO + name
            data = b"jar"
            if name.startswith(("source/", "licenses/")):
                directory, filename = name.split("/")
                kind = "sources" if directory == "source" else "licenses"
                path = profile.RESOURCES + "backend-" + kind + "/cryptomator/" + filename
                data = json_bytes(lock) if directory == "source" else b"notice"
            if name == "runtime/bin/java" or name.endswith(".dylib"):
                data = image(filetype=6 if name.endswith(".dylib") else 2)
            app.put(path, data, 0o755 if name in ("runtime/bin/java", "lurker-cryptomator") else 0o644)
            java["files"][name] = sha(data)
        pins = {key: sha(json_bytes(self.records[key[0]][key[1]])) for key in profile.PINS}
        self.enterContext(patch.dict(profile.PINS, pins))
        self.write_metadata()

    def write_metadata(self):
        for name, path in profile.MANIFESTS.items():
            self.app.put(path, json_bytes(self.records[name]))

    def test_signed_tree_inputs_have_final_macho_sections_and_installer_files(self):
        audited, inputs = profile.audit_app(self.root, None)
        self.assertIsNone(inputs["source_commit"])
        self.assertEqual(audited["version"], "0.1.0")
        self.assertEqual(audited["files"], profile.tree_files(self.root))
        self.assertEqual(inputs["files"]["Contents/Helpers/cryfs"]["native"], audited["native"]["Contents/Helpers/cryfs"])

    def test_wrong_transport_and_changed_pins_are_rejected(self):
        for backend, field in (("cryfs", "mount"), ("gocryptfs", "patches"), ("veracrypt", "source_archives"),
                               ("cryptomator", "sources")):
            with self.subTest(backend=backend), patch.dict(self.records[backend], {field: {"changed": True}}):
                self.write_metadata()
                with self.assertRaisesRegex(ValueError, "(profile|transport)"):
                    profile.audit_app(self.root, None)

    def test_undeclared_code_and_unsafe_links_are_rejected(self):
        path = self.app.put("Contents/Helpers/extra", image(), 0o755)
        with self.assertRaisesRegex(ValueError, "app payload"):
            profile.audit_app(self.root, None)
        path.unlink()
        path.symlink_to("/tmp/untrusted")
        with self.assertRaisesRegex(ValueError, "link"):
            profile.audit_app(self.root, None)

    def test_missing_java_and_wrong_cpu_are_rejected(self):
        path = self.root / profile.CRYPTO / "runtime/bin/java"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            profile.audit_app(self.root, None)
        self.app.put(profile.CRYPTO + "runtime/bin/java", image(cpu=0x01000007), 0o755)
        with self.assertRaisesRegex(ValueError, "declared target"):
            profile.audit_app(self.root, None)

    def test_changed_jar_cannot_be_approved_by_editing_file_list(self):
        self.app.put(profile.CRYPTO + "mods/example.jar", b"changed")
        with self.assertRaisesRegex(ValueError, "distribution data"):
            profile.audit_app(self.root, None)
        self.records["cryptomator"]["files"]["mods/example.jar"] = sha(b"changed")
        self.write_metadata()
        with self.assertRaisesRegex(ValueError, "module, launcher or source"):
            profile.audit_app(self.root, None)
