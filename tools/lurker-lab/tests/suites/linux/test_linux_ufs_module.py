import gzip
import hashlib
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_ufs_module import (
    admit_writable_ufs1, arch_ufs_write_support, loaded_build_id, module_build_id, read_ufs_formatter, read_ufs_module,
    ubuntu_ufs_write_support,
)


class LinuxUfsModuleTests(unittest.TestCase):
    def setUp(self):
        self.identity = SimpleNamespace(system="Linux", release="7.3.0-test", boot="assigned-boot")
        self.source = {
            "name": "ufs",
            "filename": "/lib/modules/7.3.0-test/kernel/fs/ufs/ufs.ko",
            "sha256": "a" * 64,
            "vermagic": "7.3.0-test SMP",
            "srcversion": "DEADBEEF",
            "loaded": False,
        }
        module = patch("lurker_lab.suites.linux.linux_ufs_module.module")
        system = patch("lurker_lab.suites.linux.linux_ufs_module.platform.system", return_value="Linux")
        release = patch("lurker_lab.suites.linux.linux_ufs_module.platform.release", return_value=self.identity.release)
        for context in (module, system, release):
            self.addCleanup(context.stop)
        self.module = module.start()
        system.start()
        release.start()
        self.module.return_value = {"status": "ready", "observed": self.source}

    def test_selected_module_evidence_without_loading(self):
        result = read_ufs_module(self.identity)
        self.assertTrue(result["ready"])
        self.assertFalse(result["loaded_source_matches"])
        self.assertEqual(result["boot"], "assigned-boot")
        self.assertEqual(result["module"]["sha256"], "a" * 64)
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])

    def test_boot_configuration_alone_does_not_describe_an_independent_module(self):
        self.identity.host_id = 'debian'
        configuration = {'available': True, 'options': {'CONFIG_UFS_FS_WRITE': 'n'}}
        case = Mock()
        with patch('lurker_lab.suites.linux.linux_ufs_module.ufs_boot_configuration', return_value=configuration):
            self.assertEqual(admit_writable_ufs1(case, self.identity), self.source['sha256'])
        case.block.assert_not_called()
        label, evidence = case.add_evidence.call_args.args
        self.assertEqual(label, 'ufs-write-support')
        self.assertEqual(evidence['status'], 'unknown')
        self.assertEqual(evidence['configuration'], configuration)

    def test_loaded_module_requires_matching_source(self):
        self.source["loaded"] = True
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.source["loaded_srcversion"] = "ABC"
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.source["loaded_srcversion"] = self.source["srcversion"]
        self.assertTrue(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.module.return_value["status"] = "blocked"
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])

    def test_builtin_inventory_does_not_supply_a_module_digest(self):
        self.module.return_value["observed"] = {
            "loaded": True, "filename": "(builtin)", "builtin_inventory_sha256": "b" * 64,
        }
        self.assertFalse(read_ufs_module(self.identity)["ready"])

    def test_build_id_can_verify_a_module_without_a_source_version(self):
        self.source.update(srcversion="", loaded=True)
        build_id = "ab" * 20
        with (
            patch("lurker_lab.suites.linux.linux_ufs_module.module_build_id", return_value=build_id),
            patch("lurker_lab.suites.linux.linux_ufs_module.loaded_build_id", return_value=build_id) as loaded,
        ):
            observation = read_ufs_module(self.identity, require_loaded=True)
            self.assertTrue(observation["ready"])
            self.assertTrue(observation["loaded_build_id_matches"])
            self.assertFalse(observation["loaded_source_matches"])
            loaded.return_value = "cd" * 20
            self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])
            self.source.update(srcversion="DEADBEEF", loaded_srcversion="DEADC0DE")
            loaded.return_value = build_id
            self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])

    def test_readelf_build_id_is_tied_to_the_verified_file_bytes(self):
        name = Path(self.source["filename"])
        build_id = "ab" * 20
        output = ("    Build ID: " + build_id + "\n").encode()
        with (
            patch("lurker_lab.suites.linux.linux_ufs_module.trusted_path"),
            patch("lurker_lab.suites.linux.linux_ufs_module.sha256_file", return_value=self.source["sha256"]),
            patch("lurker_lab.suites.linux.linux_ufs_module.subprocess.check_output", return_value=output) as invoke,
        ):
            self.assertEqual(module_build_id(name, self.source["sha256"]), build_id)
            self.assertIsNone(module_build_id(name, "b" * 64))
            invoke.return_value = output * 2
            self.assertIsNone(module_build_id(name, self.source["sha256"]))

    def test_kernel_note_requires_its_exact_gnu_record(self):
        value = bytes.fromhex("ab" * 20)
        packet = struct.pack("=III", 4, len(value), 3) + b"GNU\0" + value
        with TemporaryDirectory() as directory:
            note = Path(directory) / ".note.gnu.build-id"
            note.write_bytes(packet)
            self.assertEqual(loaded_build_id(note), value.hex())
            for bad in (packet[:-1], packet + b"x", packet.replace(b"GNU", b"SYS")):
                note.write_bytes(bad)
                self.assertIsNone(loaded_build_id(note))

    def test_rejects_another_kernel_before_observing_the_module(self):
        self.identity.release = "7.3.0-other"
        with self.assertRaisesRegex(ValueError, "running Linux kernel"):
            read_ufs_module(self.identity)
        self.module.assert_not_called()

    def test_missing_or_untrusted_ufs_formatter_stays_blocked(self):
        namespace = "lurker_lab.suites.linux.linux_ufs_module"
        with patch(namespace + ".find_formatter", return_value=None) as find:
            result = read_ufs_formatter({"PATH": "/usr/local/bin:/usr/bin"})
            self.assertFalse(result["ready"])
            find.assert_called_once_with()
            find.side_effect = ValueError("unsafe administrator-owned path")
            self.assertEqual(read_ufs_formatter({}), {"ready": False, "problem": "unsafe administrator-owned path"})


class UbuntuUfsConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.release = "7.3.0-test"
        temporary = self.enterContext(TemporaryDirectory())
        self.root = Path(temporary)
        self.module_name = f"/lib/modules/{self.release}/kernel/fs/ufs/ufs.ko.zst"
        self.module = self.local(self.module_name)
        self.config = self.local(f"/boot/config-{self.release}")
        self.manifest = self.local(f"/var/lib/dpkg/info/linux-modules-{self.release}.md5sums")
        for path in (self.module, self.config, self.manifest):
            path.parent.mkdir(parents=True)
        self.module.write_bytes(b"packaged UFS driver fixture")
        self.selected = {"filename": self.module_name, "sha256": hashlib.sha256(self.module.read_bytes()).hexdigest()}
        self.enterContext(patch("lurker_lab.suites.linux.linux_ufs_module.Path", side_effect=self.local))
        self.enterContext(patch("lurker_lab.suites.linux.linux_ufs_module.trusted_path"))

    def local(self, name):
        return self.root / name.lstrip("/")

    def packaged_config(self, lines):
        self.config.write_text(lines)
        self.manifest.write_text("".join(
            f"{hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()}  {str(path).lstrip('/')}\n"
            for path in (self.config, self.module)
        ))

    def test_only_a_verified_package_configuration_can_prove_read_only_support(self):
        for option, expected in (("# CONFIG_UFS_FS_WRITE is not set\n", "disabled"),
                                 ("CONFIG_UFS_FS_WRITE=y\n", "configured"),
                                 ("", "unknown")):
            with self.subTest(option=option):
                self.packaged_config("CONFIG_UFS_FS=m\n" + option)
                observation = ubuntu_ufs_write_support(self.release, self.selected)
                self.assertEqual(observation["status"], expected)
                self.assertEqual(observation["package"], "linux-modules-" + self.release)

    def test_untracked_overrides_cannot_inherit_the_stock_configuration(self):
        self.packaged_config("CONFIG_UFS_FS=m\n# CONFIG_UFS_FS_WRITE is not set\n")
        name = f"/lib/modules/{self.release}/updates/ufs.ko"
        override = self.local(name)
        override.parent.mkdir()
        override.write_bytes(b"site-built UFS module")
        changed = {"filename": name, "sha256": hashlib.sha256(override.read_bytes()).hexdigest()}
        self.assertEqual(ubuntu_ufs_write_support(self.release, changed)["status"], "unknown")
        self.module.write_bytes(override.read_bytes())
        changed["filename"] = self.module_name
        self.assertEqual(ubuntu_ufs_write_support(self.release, changed)["status"], "unknown")

    def test_a_modified_boot_config_cannot_prove_the_module_read_only(self):
        self.packaged_config("CONFIG_UFS_FS=m\nCONFIG_UFS_FS_WRITE=y\n")
        self.config.write_text("CONFIG_UFS_FS=m\n# CONFIG_UFS_FS_WRITE is not set\n")
        self.assertEqual(ubuntu_ufs_write_support(self.release, self.selected)["status"], "unknown")


class ArchUfsConfigurationTests(unittest.TestCase):
    def test_requires_the_native_package_record_and_exact_module_digest(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        release = "7.3.7-arch1-1"
        module_name = f"/usr/lib/modules/{release}/kernel/fs/ufs/ufs.ko.zst"

        def local(path):
            return root / str(path).lstrip("/")

        module = local(module_name)
        config = local("/proc/config.gz")
        manifest = local("/var/lib/pacman/local/linux-7.3.7.arch1-1/mtree")
        for path in (module, config, manifest):
            path.parent.mkdir(parents=True)
        module.write_bytes(b"original kernel module")
        checksum = hashlib.sha256(module.read_bytes()).hexdigest()
        selection = {"filename": module_name, "sha256": checksum}
        row = f".{module} time=1796402490.0 size=22 sha256digest={checksum}\n".encode("ascii")
        manifest.write_bytes(gzip.compress(row))
        config.write_bytes(gzip.compress(b"CONFIG_UFS_FS=m\n# CONFIG_UFS_FS_WRITE is not set\n"))
        namespace = "lurker_lab.suites.linux.linux_ufs_module."
        with (patch(namespace + "Path", side_effect=local), patch(namespace + "trusted_path"),
              patch(namespace + "subprocess.check_output", side_effect=[b"linux\n", b"linux 7.3.7.arch1-1\n"] * 3)):
            result = arch_ufs_write_support(release, selection)
            self.assertEqual((result["status"], result["package"], result["module_sha256"]), ("disabled", "linux", checksum))
            manifest.write_bytes(gzip.compress(row + row))
            self.assertEqual(arch_ufs_write_support(release, selection)["status"], "unknown")
            manifest.write_bytes(gzip.compress(row))
            module.write_bytes(b"local replacement")
            self.assertEqual(arch_ufs_write_support(release, selection)["status"], "unknown")
