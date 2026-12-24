import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites.storage import storage_payload_worker as worker
from lurker_lab.suites.netbsd.netbsd_cgd_parameters import cgd_parameters
from netbsd.test_netbsd_cgd_parameters import SIDE_CAR


@unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
class NetBSDStoragePayloadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.transaction = "a" * 32
        root = "/srv/build/lurker/protected/lab/netbsd-storage-fixtures/" + self.transaction
        self.mount = {"system": "NetBSD", "source": "/dev/cgd0d", "filesystem": "ffs", "readonly": False,
                      "fsid_authority": "descriptor", "mountpoint": root + "/mnt",
                      "root": {"uid": os.getuid(), "gid": os.getgid(), "mode": 0o40700}}
        source = {"device": 5, "inode": 31, "uid": os.getuid(), "gid": os.getgid(), "mode": 0o100600}
        sidecar = source | {"inode": 32, "size": len(SIDE_CAR), "profile": cgd_parameters(SIDE_CAR)}
        cgd = {"path": "/dev/cgd0d", "unit": "cgd0", "cipher": "aes-xts",
               "backing": {"authority": "VNDIOCGET", "source_device": 5, "source_inode": 31}}
        self.chain = {"system": "NetBSD", "boot": "123", "image": root + "/source/image", "source": source,
                      "profile": {"sidecar": sidecar}, "cgd": cgd, "mount": self.mount, "wapbl": True,
                      "ffs": {"filesystem": "ufs2", "filesystem_id": "123:456", "superblock_offset": 65536}}
        self.request = {"schema": 1, "lock": {"uid": os.getuid(), "boot": "123"}, "transaction": self.transaction,
                        "image": self.chain["image"], "expected_image": source, "mountpoint": self.mount["mountpoint"],
                        "expected_mount": self.mount}
        self.manifest = {"schema": 1, "profile": "installed-netbsd-storage-v1", "transaction": self.transaction,
                         "phase": "write", "uid": os.getuid(), "gid": os.getgid(), "sudo": "/usr/pkg/bin/sudo",
                         "journal": str(self.directory / "journal"), "chain_request": self.request,
                         "expected_chain": self.chain, "inputs": "unused-fixture", "compiler": "/usr/bin/cc"}

    def test_manifest_requires_its_original_netbsd_vnode_and_ffs(self):
        path = self.directory / "manifest.json"
        with patch("platform.system", return_value="NetBSD"):
            path.write_text(json.dumps(self.manifest))
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
            self.chain["cgd"]["backing"]["source_inode"] += 1
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, "NetBSD CGD"):
                worker.storage_payload_manifest(path)

    def test_sqlite_manifest_keeps_the_same_cgd_chain_and_requires_reopen_identity(self):
        self.manifest.pop("inputs")
        self.manifest.update(profile="installed-netbsd-sqlite-v1", expected_profile=None)
        path = self.directory / "manifest.json"
        with patch("platform.system", return_value="NetBSD"):
            path.write_text(json.dumps(self.manifest))
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
            self.manifest["phase"] = "append"
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, "original database identity"):
                worker.storage_payload_manifest(path)
            self.manifest["expected_profile"] = {"database": {"inode": 42}, "directory": {"inode": 43}}
            path.write_text(json.dumps(self.manifest))
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
            self.chain["wapbl"] = False
            path.write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, "NetBSD CGD"):
                worker.storage_payload_manifest(path)

    def test_worker_passes_only_fixed_mount_observation_to_netbsd_administrator(self):
        self.check_worker(False)

    def test_configured_close_worker_binds_the_protected_fixture(self):
        self.manifest['profile'] = 'installed-netbsd-configured-close-v1'
        self.check_worker(True)

    def test_ffs1_worker_requests_the_original_filesystem(self):
        self.manifest['profile'] = 'installed-netbsd-ufs1-v1'
        self.chain['ffs'].update(filesystem='ufs1', superblock_offset=8192)
        self.check_worker(False, ffs1=True)

    def test_reboot_worker_observes_current_boot_with_original_lock(self):
        self.manifest['profile'] = 'installed-netbsd-reboot-v1'
        self.chain['boot'] = '124'
        path = self.directory / 'manifest.json'
        path.write_text(json.dumps(self.manifest))
        with (patch("platform.system", return_value="NetBSD"),
              patch.object(worker, "netbsd_boot_identity", return_value='124')):
            self.assertEqual(worker.storage_payload_manifest(path), self.manifest)
        self.check_worker(False, allow_reboot=True)

    def check_worker(self, configured_close, *, ffs1=False, allow_reboot=False):
        packets = []

        def query(journal, label, argv, **options):
            self.assertEqual(argv[5:], ["/usr/pkg/bin/sudo", "-n", "/usr/pkg/bin/python3.14", "-I",
                                        "-S", "-B", "-c", "netbsd-fixture-program"])
            packets.append(json.loads(Path(argv[4]).read_text()))
            output, errors = Path(journal) / (label + ".out"), Path(journal) / (label + ".err")
            output.write_text(json.dumps(self.chain))
            errors.touch()
            return {"exit": 0, "stdout": {"path": str(output)}, "stderr": {"path": str(errors)}}

        with (patch.object(worker, "load_payload_inputs"),
              patch.object(worker, "netbsd_administrator_python", return_value="/usr/pkg/bin/python3.14"),
              patch.object(worker, "administrator_netbsd_fixture_source", return_value="netbsd-fixture-program") as source,
              patch.object(worker.native_probe, "native_query", side_effect=query),
              patch.object(worker, "compile_mount_probe", return_value={}),
              patch.object(worker, "NativeMountProbe"),
              patch.object(worker, "MountGuard", return_value=MagicMock()),
              patch.object(worker, "run_payload_phase", return_value={})):
            result = {}
            worker.run_storage_payload(self.manifest, result)
        expected = {"schema": 1, "action": "observe-payload", "lock": self.request["lock"],
                    "transaction": self.transaction, "expected_mount": self.mount}
        if ffs1:
            expected['filesystem'] = 'ufs1'
        source.assert_called_once_with(configured_close=configured_close, ffs1=ffs1, allow_reboot=allow_reboot)
        self.assertEqual(packets, [expected, expected])
        self.assertEqual(result["status"], "PASS")
