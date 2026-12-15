import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.netbsd.netbsd_cryfs_namespace_worker import cryfs_namespace


class NetBSDCryfsNamespaceWorkerTests(unittest.TestCase):
    @unittest.skipIf(os.getuid() == 0, "requires the worker's ordinary login identity")
    def test_namespace_uses_a_new_journal_outside_the_verified_mount(self):
        vault = "/backing/cryfs-vault"
        mount = {"mountpoint": "/mnt/cryfs", "filesystem": ("puffs|cryfs@" + vault)[:31], "source": "/dev/puffs",
                 "readonly": False, "root": {"uid": os.getuid()}}
        steps = [{"id": action, "status": "PASS"} for action in NAMESPACE_ACTIONS]

        def operation(guard, payloads, phase, journal):
            self.assertTrue(journal.parent.is_dir())
            self.assertEqual(journal.parent.stat().st_mode & 0o777, 0o700)
            return {"status": "PASS", "protected_unchanged": True, "namespace_directory_remaining": False, "actions": steps}

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "journal"
            request = {"vault": vault, "mount": mount, "compiled": {}, "inputs": "/work/payloads", "journal": str(path)}
            module = "lurker_lab.suites.netbsd.netbsd_cryfs_namespace_worker."
            with (patch("platform.system", return_value="NetBSD"), patch(module + "load_payload_inputs"),
                  patch(module + "MountGuard"), patch(module + "NativeMountProbe"),
                  patch(module + "run_payload_phase", side_effect=operation),
                  patch(module + "run_namespace_phase", side_effect=operation) as namespace):
                result = {}
                cryfs_namespace(request, result)
                self.assertTrue(result["namespace"]["protected_unchanged"])
                self.assertEqual(namespace.call_args.args[-1], path / "namespace")
                with self.assertRaises(FileExistsError):
                    cryfs_namespace(request, {})
