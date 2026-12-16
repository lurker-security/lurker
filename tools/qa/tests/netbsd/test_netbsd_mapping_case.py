import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.planning.catalog import PILOT_IDS
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.netbsd.netbsd_mapping_case import netbsd_mapping_case
from lurker_lab.suites.netbsd.netbsd_mapping_recipe import netbsd_mapping_recipe
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.worker import required_capabilities


class NetBSDMappingCaseTests(unittest.TestCase):
    def test_native_selection_requires_its_fuse_capability_and_package(self):
        _, rows = development_catalog(["netbsd"], "0" * 64, supported_operations("netbsd"), suite="netbsd")
        case = next(row for row in rows if row["id"] == "N05")
        self.assertCountEqual([row["id"] for row in rows], (*PILOT_IDS, "N02", "N03", "N04", "N05", *("V01",) * 8, "V09"))
        self.assertEqual({row['key'].split('/')[3] for row in rows if row['id'] == 'V01'},
                         {'ufs1', 'ufs2', 'fat32', 'ntfs', 'ext4', 'exfat', 'hammer2', 'zfs'})
        self.assertEqual(case["requires"][0].split("/")[:2], ["netbsd", "B05"])
        self.assertEqual(required_capabilities(netbsd_mapping_recipe()), {"host.netbsd-fuse"})
        with self.assertRaisesRegex(ValueError, "requires the NetBSD host"):
            development_catalog(["openbsd"], "1" * 64, supported_operations("openbsd"), suite="netbsd")

    @unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
    def test_mapping_observation_is_independent_and_plain_fixture_cleanup_runs(self):
        case_recipe = netbsd_mapping_recipe()
        identity = SimpleNamespace(host_id="netbsd", system="NetBSD", uid=os.getuid())
        result = {"status": "completed", "exit": 0, "protocol_valid": True, "argv": [], "published_log": "withheld",
                  "duration_ms": 10}
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary).resolve()
            observation = {"filesystem": ("puffs|cryfs@" + str(work / "cryfs-mapping/vault"))[:31], "source": "/dev/puffs",
                           "readonly": False, "root": {"uid": os.getuid()}}
            case = SimpleNamespace(recipe=case_recipe, planned={"key": case_recipe["key"]}, status="PASS", retained=[],
                                   guard=Mock(), check=Mock(), add_evidence=Mock(), cleanup_operation=Mock(return_value=result),
                                   operation=Mock(), work=work)

            def private_terminal(label, *args, **kwargs):
                if label == "cryfs-create":
                    (work / "cryfs-mapping/vault").mkdir(mode=0o700)
                return result

            case.private_terminal_operation = Mock(side_effect=private_terminal)
            context = "lurker_lab.suites.netbsd.netbsd_mapping_case."
            with (patch("platform.system", return_value="NetBSD"),
                  patch(context + "installed_candidate", return_value="/usr/pkg/bin/lurker"),
                  patch(context + "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}),
                  patch(context + "private_environment", return_value={}),
                  patch(context + "capture_storage", return_value=(None, {"valid": True})),
                  patch(context + "cryfs_process_snapshot", return_value={}),
                  patch(context + "compile_mount_probe"),
                  patch(context + "NativeMountProbe", return_value=SimpleNamespace(identity=lambda *args: observation)),
                  patch(context + "MountGuard", return_value=MagicMock()),
                  patch(context + "netbsd_cryfs_mapping",
                        return_value={"ordinary_io": True, "shared_writable_mapping_unsupported": True})):
                netbsd_mapping_case(case, SimpleNamespace(tools={"cc": "/usr/bin/cc"}), identity, {})
            self.assertFalse((work / "cryfs-mapping").exists())
            self.assertEqual(case.cleanup, "clean")
            self.assertTrue(next(call.args[1] for call in case.check.call_args_list if call.args[0] == "cryfs-mounted"))
            self.assertIn(unittest.mock.call("cryfs-ordinary-io", True), case.check.call_args_list)
            self.assertIn(unittest.mock.call("shared-writable-mapping-unsupported", True), case.check.call_args_list)
            self.assertEqual(case.cleanup_operation.call_args.args[1][-4:-1], ["unmount", "--type", "auto"])
