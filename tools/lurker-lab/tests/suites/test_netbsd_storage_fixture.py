import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.netbsd.netbsd_storage_fixture import administrator_netbsd_fixture_source, netbsd_fixture_operation


class NetBSDStorageFixtureTests(unittest.TestCase):
    def test_fixed_os_python_source_runs_without_importing_the_tool_package(self):
        script = administrator_netbsd_fixture_source()
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script],
                                input=b'{"schema":1,"schema":2}', capture_output=True, check=False, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {"error_type": "ValueError", "schema": 1, "state": "refused"})

    def test_ffs1_requires_its_original_fixture_authority(self):
        request = {"schema": 1, "action": "prepare", "transaction": "c" * 32, "lock": {}}
        guard_path = "lurker_lab.suites.netbsd.netbsd_storage_fixture.guard_owner"
        with patch(guard_path, side_effect=ValueError("original host lock required")) as guard:
            with self.assertRaisesRegex(ValueError, "planned filesystem"):
                netbsd_fixture_operation(request | {"filesystem": "ufs1"})
            with self.assertRaisesRegex(ValueError, "planned filesystem"):
                netbsd_fixture_operation(request, ffs1=True)
            with self.assertRaisesRegex(ValueError, "planned filesystem"):
                netbsd_fixture_operation(request | {"filesystem": "ntfs"}, ffs1=True)
            guard.assert_not_called()
            with self.assertRaisesRegex(ValueError, "original host lock required"):
                netbsd_fixture_operation(request | {"filesystem": "ufs1"}, ffs1=True)
            guard.assert_called_once_with(request["lock"], allow_confirmed_reboot=False)

    def test_original_fixture_observation_order_and_retirement(self):
        prefix = "lurker_lab.suites.netbsd.netbsd_storage_fixture."
        owner = {"uid": os.getuid(), "boot": "123"}
        transaction = "a" * 32

        def request(action, **extra):
            return netbsd_fixture_operation({"schema": 1, "action": action, "lock": owner,
                                             "transaction": transaction, **extra})

        def directory(path, mode=0o700):
            path.mkdir(mode=mode, exist_ok=True)
            return path

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary) / "fixtures"
            source = {"device": 1, "inode": 10}
            profile = {"sidecar": {"profile": {"verification": "ffs"}}}
            observed = {"ffs": {"filesystem_id": "123:567"}, "mount": {"source": "/dev/cgd0d"}}
            with (patch(prefix + "NETBSD_FIXTURE_BASE", str(base)),
                  patch(prefix + "guard_owner", return_value=owner),
                  patch(prefix + "root_path", side_effect=lambda path, *args, **kwargs: path),
                  patch(prefix + "root_directory", side_effect=directory),
                  patch(prefix + "save_record", side_effect=atomic_json),
                  patch(prefix + "netbsd_fixture_mounts"),
                  patch(prefix + "netbsd_fixture_source", return_value=(source, profile)),
                  patch(prefix + "netbsd_storage_released", return_value={"kernel_cgd": 0}),
                  patch(prefix + "observe_mounted_cgd", return_value=observed) as mount):
                prepared = request("prepare")
                self.assertEqual(prepared["state"]["status"], "prepared")
                self.assertEqual(prepared["state"]["sequence"], 1)
                self.assertEqual(Path(prepared["claim"]["image"]), base / transaction / "source/image")
                with self.assertRaisesRegex(ValueError, "order"):
                    request("observe-open-write", expected_mount={})
                with self.assertRaisesRegex(ValueError, "filesystem"):
                    request("bind-source", filesystem="btrfs")
                with self.assertRaisesRegex(ValueError, "unexpected owner, path, or state"):
                    request("bind-source", filesystem="ntfs")
                bound = request("bind-source")
                self.assertEqual(bound["claim"]["profile"], profile)
                self.assertEqual(bound["state"]["status"], "closed")
                opened = request("observe-open-write", expected_mount=observed["mount"])
                self.assertEqual(opened["state"]["ffs_id"], "123:567")
                self.assertEqual(mount.call_args.kwargs, {"filesystem": "ffs", "boot": None})
                self.assertEqual(request("observe-payload", expected_mount=observed["mount"]), observed)
                self.assertEqual(request("inspect")["state"]["sequence"], opened["state"]["sequence"])
                with self.assertRaisesRegex(ValueError, "original open fixture"):
                    request("observe-payload", expected_mount={"source": "/dev/cgd1d"})
                with self.assertRaisesRegex(ValueError, "order"):
                    request("retire")
                closed = request("observe-close-write")
                self.assertEqual(closed["state"]["next_phase"], 1)
                mount.return_value = {"ffs": {"filesystem_id": "456:789"}}
                with self.assertRaisesRegex(ValueError, "different FFSv2"):
                    request("observe-open-append", expected_mount={})
                self.assertEqual(request("inspect")["state"]["pending_action"], "observe-open-append")
                with self.assertRaisesRegex(ValueError, "uncertain"):
                    request("retire")

    def test_configured_close_has_a_protected_cgd_source_directory(self):
        prefix = "lurker_lab.suites.netbsd.netbsd_storage_fixture."
        owner = {"uid": os.getuid()}
        request = {"schema": 1, "action": "prepare", "lock": owner, "transaction": "b" * 32}

        def directory(path, mode=0o700):
            path.mkdir(mode=mode, exist_ok=True)
            path.chmod(mode)
            return path

        with tempfile.TemporaryDirectory() as temporary:
            with (patch(prefix + "NETBSD_FIXTURE_BASE", str(Path(temporary) / "fixtures")),
                  patch(prefix + "guard_owner", return_value=owner),
                  patch(prefix + "root_path", side_effect=lambda path, *args, **kwargs: path),
                  patch(prefix + "root_directory", side_effect=directory) as protected,
                  patch(prefix + "save_record", side_effect=atomic_json),
                  patch(prefix + "netbsd_fixture_mounts"),
                  patch(prefix + "netbsd_storage_released", return_value={"kernel_cgd": 0})):
                claim = netbsd_fixture_operation(request, configured_close=True)["claim"]
                self.assertIs(claim["configured_close"], True)
                protected.assert_called_with(Path(claim["source_parent"]), 0o755)
                self.assertEqual(Path(claim["mountpoint"]).stat().st_mode & 0o777, 0o700)
                with self.assertRaisesRegex(ValueError, "unexpected owner, path, or state"):
                    netbsd_fixture_operation(request | {"action": "inspect"})
                retired = netbsd_fixture_operation(request | {"action": "retire"}, configured_close=True)
                self.assertEqual(retired["state"]["status"], "retired")
