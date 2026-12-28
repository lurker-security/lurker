import hashlib
import os
import plistlib
import shutil
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.packages import portable_dmg as dmg
from lurker_lab.suites.packages import portable_dmg_profile as profile
from lurker_lab.suites.macos.macos_copy import copy_app_files
from packages.test_mach_o import image, linkage
from macos import test_macos_app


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
                     "source/pom.xml", "source/src/main/java/module-info.java",
                     "source/src/main/java/org/lurker/cryptomator/Main.java",
                     "runtime/bin/java", "runtime/lib/server/libjvm.dylib", "runtime/lib/libjli.dylib", "lurker-cryptomator",
                     "licenses/CRYPTOMATOR-NOTICES.md", "licenses/LURKER-CRYPTOMATOR-AGPL-3.0.txt", "source/dependencies.lock.json"):
            path = profile.CRYPTO + name
            data = b"jar"
            if name.startswith(("source/", "licenses/")):
                directory, filename = name.split("/", 1)
                kind = "sources" if directory == "source" else "licenses"
                path = profile.RESOURCES + "backend-" + kind + "/cryptomator/" + filename
                data = json_bytes(lock) if directory == "source" else b"notice"
            if name == "runtime/bin/java" or name.endswith(".dylib"):
                data = image(filetype=6 if name.endswith(".dylib") else 2)
            app.put(path, data, 0o755 if name in ("runtime/bin/java", "lurker-cryptomator") else 0o644)
            java["files"][name] = sha(data)
        artifacts = {}
        for name, library in profile.FILESYSTEM_HELPERS.items():
            binary = image(extra_command=linkage(12, library) if library else b"")
            app.put(profile.HELPERS + name, binary, 0o755)
            artifacts["Helpers/" + name] = sha(b"original")
        for name in profile.FILESYSTEM_NOTICES:
            relative = profile.FILESYSTEM_LICENSES + name
            app.put("Contents/" + relative, b"notice")
            artifacts[relative] = sha(b"notice")
        self.records["filesystems"] = dict(schema=1, architecture="arm64", artifacts=artifacts)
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

    def test_release_patch_lists_do_not_select_the_installed_program(self):
        self.records["gocryptfs"]["patches"] = {"native-fix.patch": "1" * 64}
        self.write_metadata()
        profile.audit_app(self.root, None)

    def test_wrong_transport_or_module_profile_is_rejected(self):
        for backend, field in (("cryfs", "mount"), ("gocryptfs", "mount"), ("cryptomator", "sources")):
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

    def test_empty_java_directories_do_not_authorize_unlisted_files(self):
        folder = self.root / profile.CRYPTO / "runtime/lib/empty"
        folder.mkdir()
        _, inputs = profile.audit_app(self.root, None)
        self.assertEqual(inputs["files"][profile.CRYPTO + "runtime/lib/empty"], {"directory": True})
        (folder / "unlisted").write_bytes(b"unlisted")
        with self.assertRaisesRegex(ValueError, "app payload"):
            profile.audit_app(self.root, None)

    def test_missing_java_and_wrong_cpu_are_rejected(self):
        path = self.root / profile.CRYPTO / "runtime/bin/java"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            profile.audit_app(self.root, None)
        self.app.put(profile.CRYPTO + "runtime/bin/java", image(cpu=0x01000007), 0o755)
        with self.assertRaisesRegex(ValueError, "declared target"):
            profile.audit_app(self.root, None)

    def test_missing_helper_or_foreign_executable_is_rejected(self):
        artifacts = self.records["filesystems"]["artifacts"]
        artifacts["Helpers/other"] = sha(b"foreign")
        self.write_metadata()
        with self.assertRaisesRegex(ValueError, "Unexpected Mac filesystem"):
            profile.audit_app(self.root, None)
        del artifacts["Helpers/other"], artifacts["Helpers/mkfs.xfs"]
        self.write_metadata()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            profile.audit_app(self.root, None)

    def test_release_source_matches_the_manifest_for_the_assigned_app(self):
        path = "src/main/java/org/lurker/cryptomator/Main.java"
        self.app.put(profile.RESOURCES + "backend-sources/cryptomator/" + path, b"current source")
        with self.assertRaisesRegex(ValueError, "distribution data"):
            profile.audit_app(self.root, None)
        self.records["cryptomator"]["files"]["source/" + path] = sha(b"current source")
        self.write_metadata()
        profile.audit_app(self.root, None)

    def test_changed_jar_cannot_be_approved_by_editing_file_list(self):
        self.app.put(profile.CRYPTO + "mods/example.jar", b"changed")
        with self.assertRaisesRegex(ValueError, "distribution data"):
            profile.audit_app(self.root, None)
        self.records["cryptomator"]["files"]["mods/example.jar"] = sha(b"changed")
        self.write_metadata()
        with self.assertRaisesRegex(ValueError, "module, launcher or source"):
            profile.audit_app(self.root, None)

    def prepare_image(self):
        self.scratch = self.root.parent / "private"
        self.scratch.mkdir(mode=0o700)
        self.image = self.root.parent / "candidate"
        self.image.write_bytes(b"inert test input")
        self.identity = SimpleNamespace(uid=os.getuid())
        self.calls = {}
        self.devices = [{"dev-entry": "/dev/disk23"},
                        {"dev-entry": "/dev/disk23s1", "mount-point": str(self.scratch / "mounted")}]
        self.system = b"27.1"
        self.signer = "Signature=adhoc"
        self.changed_uuid = False
        self.enterContext(patch.object(dmg, "check_host"))
        self.enterContext(patch.object(dmg, "command", self.command))
        self.enterContext(patch.dict(profile.ASSETS, {"assets/macos/dmg-background.tiff": sha(b"picture")}))

    def command(self, scratch, label, argv):
        self.calls[label] = argv
        if label == "system-version":
            return self.system
        if label == "attach":
            mount = scratch / "mounted"
            shutil.copytree(self.root, mount / "Lurker.app", symlinks=True)
            (mount / "Applications").symlink_to("/Applications")
            (mount / ".background").mkdir()
            for name in (".DS_Store", ".background/background.tiff", ".background/Install Lurker.txt"):
                (mount / name).write_bytes(b"picture")
                (mount / name).chmod(0o644)
            return plistlib.dumps({"system-entities": self.devices})
        if label.startswith("images-"):
            images = [] if label in ("images-before", "images-after") else [
                {"image-path": str(self.image), "system-entities": self.devices}]
            return plistlib.dumps({"images": images})
        if label.startswith("volume-"):
            changed = self.changed_uuid and label == "volume-before-detach"
            return plistlib.dumps({"MountPoint": str(scratch / "mounted"), "DeviceNode": "/dev/disk23s1",
                                   "ParentWholeDisk": "disk23", "FilesystemType": "hfs", "Writable": False,
                                   "WritableMedia": False, "WritableVolume": False,
                                   "DiskUUID": "11111111-1111-1111-1111-111111111111",
                                   "VolumeUUID": ("3" if changed else "2") + "2222222-2222-2222-2222-222222222222"})
        if label == "signing-identity":
            (scratch / label).mkdir()
            (scratch / label / "stderr.log").write_text(self.signer + "\nIdentifier=org.lurker.desktop\n")
        return b""

    def test_manifest_revision_is_producer_information_only(self):
        self.prepare_image()
        result = dmg.inspect_package(self.image, self.identity, self.scratch, product_commit="b" * 40)
        self.assertEqual(result["native"]["dmg_inputs"]["source_commit"], "b" * 40)
        self.assertIsNone(result["product_commit"])
        self.assertIn("-readonly", self.calls["attach"])
        self.assertEqual(self.calls["detach"], ["/usr/bin/hdiutil", "detach", "/dev/disk23"])
        self.assertEqual(list(self.calls)[-2:], ["images-after", "verify-detached-copy"])
        self.assertEqual(result["files"], profile.tree_files(self.scratch / "Lurker.app"))

    def test_unknown_revision_does_not_require_a_checkout(self):
        self.prepare_image()
        result = dmg.inspect_package(self.image, self.identity, self.scratch)
        self.assertIsNone(result["native"]["source_commit"])
        self.assertIsNone(result["native"]["dmg_inputs"]["source_commit"])
        self.assertIsNone(result["product_commit"])

    @unittest.skipIf(os.getuid() == 0, "copy source requires a nonroot user")
    def test_detached_signed_app_keeps_readable_resources_in_protected_copy(self):
        self.prepare_image()
        result = dmg.inspect_package(self.image, self.identity, self.scratch)
        protected = self.scratch / "protected"
        copy_app_files(self.scratch / "Lurker.app", protected, result["files"], os.getuid())
        self.assertEqual(result["files"], profile.tree_files(protected))
        for name in ("backend-licenses/cryptomator/CRYPTOMATOR-NOTICES.md",
                     "backend-sources/cryptomator/dependencies.lock.json"):
            self.assertEqual((protected / profile.RESOURCES / name).stat().st_mode & 0o777, 0o644)
        self.assertEqual((protected / profile.CRYPTO / "lurker-cryptomator").stat().st_mode & 0o777, 0o755)

    def test_bad_signature_still_detaches(self):
        self.prepare_image()
        self.signer = "Signature=other"
        with self.assertRaisesRegex(ValueError, "signing identity"):
            dmg.inspect_package(self.image, self.identity, self.scratch)
        self.assertEqual(list(self.calls)[-1], "images-after")
        self.assertFalse((self.scratch / "result.json").exists())

    def test_changed_uuid_preserves_original_failure_and_attachment(self):
        self.prepare_image()
        self.system = b"25.3"
        self.changed_uuid = True
        with self.assertRaisesRegex(dmg.RetainedAttachment, "requires macOS 26.0.*identity changed"):
            dmg.inspect_package(self.image, self.identity, self.scratch)
        self.assertNotIn("detach", self.calls)
        self.assertTrue((self.scratch / "attachment.json").is_file())

    def test_non_native_host_and_input_links_are_rejected_before_attach(self):
        with self.assertRaisesRegex(ValueError, "assigned native"):
            dmg.check_host(SimpleNamespace(host_id="debian", system="Linux", arch="x86_64"))
        self.prepare_image()
        link = self.root.parent / "alias"
        link.symlink_to(self.image)
        with self.assertRaisesRegex(ValueError, "regular file"):
            dmg.inspect_package(link, self.identity, self.scratch)
        self.assertEqual(self.calls, {})

    def test_pending_signature_process_retains_its_mount(self):
        self.prepare_image()

        def pending(scratch, label, argv):
            if label == "verify-mounted-signature":
                raise dmg.RetainedAttachment("pending signature verifier")
            return self.command(scratch, label, argv)

        with patch.object(dmg, "command", pending), self.assertRaisesRegex(dmg.RetainedAttachment, "pending"):
            dmg.inspect_package(self.image, self.identity, self.scratch)
        self.assertNotIn("detach", self.calls)
        self.assertTrue((self.scratch / "attachment.json").is_file())

    def test_declaring_an_unlinked_framework_does_not_authorize_extra_code(self):
        self.records["cryfs"]["private_libraries"] = {"cryfs-libs/extra.dylib": sha(b"original")}
        self.write_metadata()
        self.app.put("Contents/Frameworks/extra.dylib", image(filetype=6), 0o755)
        with self.assertRaisesRegex(ValueError, "unreferenced"):
            profile.audit_app(self.root, None)

    def test_runtime_link_cannot_use_aliases_to_cancel_path_components(self):
        name = "runtime/legal/java.compiler/LICENSE"
        target = "runtime/legal/java.base/LICENSE"
        self.records["cryptomator"]["files"].update({name: sha(b"notice"), target: sha(b"notice")})
        self.write_metadata()
        self.app.put(profile.CRYPTO + target, b"notice")
        link = self.root / profile.CRYPTO / name
        link.parent.mkdir()
        link.symlink_to("../java.base/LICENSE")
        profile.audit_app(self.root, None)
        link.unlink()
        link.symlink_to("../wrong/../java.base/LICENSE")
        with self.assertRaisesRegex(ValueError, "Cryptomator link"):
            profile.audit_app(self.root, None)
