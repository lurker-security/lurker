"""Check the F05 console path and reject incomplete managed close evidence."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.planning.catalog import BITCOIN, key_for
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.freebsd.freebsd_cryptomator_case import KEY, busy_checks, check_backing, freebsd_cryptomator_recipe
from lurker_lab.suites.operations import execute_case, supported_operations
from lurker_lab.suites.worker import required_capabilities


class FreeBSDCryptomatorCaseTests(unittest.TestCase):
    def test_profile_uses_installed_cli_and_frozen_pdf(self):
        registry = supported_operations("freebsd")
        catalog, rows = development_catalog(["freebsd"], "1" * 64, registry, suite="freebsd-profile")
        [row] = [row for row in rows if row["id"] == "F05"]
        recipe = catalog["recipes"][row["recipe_sha256"]]
        self.assertEqual(row["key"], KEY)
        self.assertEqual(recipe, freebsd_cryptomator_recipe())
        self.assertEqual(recipe["requires"], [key_for("freebsd", "B05")])
        self.assertEqual(required_capabilities(recipe), {"fuse.device-access"})
        case, inputs, identity, state = SimpleNamespace(recipe=recipe), object(), SimpleNamespace(host_id="freebsd"), {}
        root = Path("/private/archive")
        with patch("lurker_lab.suites.operations.freebsd_cryptomator_case") as run:
            execute_case(case, {"inputs": inputs, "identity": identity, "state": state, "archive": root})
        run.assert_called_once_with(case, inputs, identity, state, root / "fixtures" / BITCOIN["sha256"])

    def test_native_fsid_payload_and_both_processes_are_required(self):
        commit, target = "1" * 40, Path("/private/mounted")
        source, fsid = "lurker-cryptomator-allocated", "0102030405060708"
        native = {"fsid": list(bytes.fromhex(fsid)), "target": str(target), "source": source, "filesystem": "fusefs"}
        session = {"mount_identity": "freebsd-fsid:" + json_bytes(native).decode(),
                   "process": {"pid": 7, "birth": "123:45"}, "supervisor": {"pid": 8, "birth": "123:44"}}
        mount = {"held_fsid": fsid, "table_fsid": fsid, "source": source,
                 "mountpoint": str(target), "filesystem": "fusefs", "readonly": False}
        steps = {name: {"exit_code": code, "prompts": prompts, "timed_out": False}
                 for name, code, prompts in (("create", 0, 2), ("mount", 0, 1), ("busy-close", 1, 0), ("normal-close", 0, 0))}
        receipt = {"case": "F05", "commit": commit, "status": "passed", "steps": steps, "managed_session": session,
                   "busy_native_mount": mount, "busy_jvm_retained": True, "busy_supervisor_retained": True,
                   "input_sha256": BITCOIN["sha256"], "busy_payload_sha256": BITCOIN["sha256"],
                   "managed_close_confirmed": True, "mount_remaining": False, "resources_released": True}
        self.assertEqual(busy_checks(receipt, target, commit, 0), ((True, True, True), True))
        variations = (({"busy_supervisor_retained": False}, (False, True, True), True),
                      ({"busy_native_mount": mount | {"table_fsid": "0" * 16}}, (True, False, True), True),
                      ({"busy_payload_sha256": "0" * 64}, (True, False, True), True),
                      ({"managed_close_confirmed": False}, (True, True, False), True),
                      ({"resources_released": False}, (True, True, False), False),
                      ({"commit": "2" * 40}, (False, False, False), False))
        for alteration, checks, released in variations:
            with self.subTest(alteration=alteration):
                self.assertEqual(busy_checks(receipt | alteration, target, commit, 0), (checks, released))

    def test_work_mount_must_be_verified_ufs2(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary) / "suite work"
            work.mkdir()
            superblock = Path(temporary) / "dumpfs.log"
            result = {"exit": 0, "retained": False, "log": superblock}
            operation = Mock(return_value=result)
            case = SimpleNamespace(work=work, operation=operation)
            identity = SimpleNamespace(sudo="/usr/local/bin/sudo")
            mounts = [{"target": "/", "source": "/dev/gpt/rootfs", "type": "ufs", "flags": ["rw"]},
                      {"target": str(work).replace(" ", r"\040"), "source": "/dev/gpt/work", "type": "ufs", "flags": ["rw"]}]
            with patch("lurker_lab.suites.freebsd.freebsd_cryptomator_case.administrator_file", side_effect=lambda path: (path, "digest")):
                superblock.write_bytes(b"magic\t19540119 (UFS2)\n")
                self.assertTrue(check_backing(case, identity, {"mounts": mounts}, {}))
                self.assertEqual(operation.call_args.args[1][-1], "/dev/gpt/work")
                superblock.write_bytes(b"magic\t11954 (UFS1)\n")
                self.assertFalse(check_backing(case, identity, {"mounts": mounts}, {}))
                operation.reset_mock()
                mounts[1]["type"] = "zfs"
                self.assertFalse(check_backing(case, identity, {"mounts": mounts}, {}))
                operation.assert_not_called()
