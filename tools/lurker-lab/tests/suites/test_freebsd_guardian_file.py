"""Verify file-only F02 selection and its installed guardian close evidence."""

from copy import deepcopy
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.catalog import BITCOIN
from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.freebsd_backing_case import PAGE, PAGE_APPEND, SECOND_FILE
from lurker_lab.suites.freebsd_guardian_file import guardian_case_key, guardian_file_checks
from lurker_lab.suites.freebsd_guardian_file_admin import administrator_guardian_file_source, guardian_file_request
from lurker_lab.suites.operations import execute_case, supported_operations
from lurker_lab.suites.qualification_requirements import other_qualification_gaps
from lurker_lab.suites.worker import required_capabilities


class FreeBSDGuardianFileTests(unittest.TestCase):
    def test_profile_runs_the_four_file_cases_and_requires_device_cases_for_qualification(self):
        catalog, rows = development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="freebsd-profile")
        selected = [row for row in rows if row["id"] == "F02"]
        self.assertEqual({row["key"] for row in selected},
                         {guardian_case_key(backend, filesystem, "file") for backend in ("geli", "veracrypt")
                          for filesystem in ("xfs", "btrfs")})
        self.assertIn("4 FreeBSD F02 routes, starting with freebsd/F02/geli/btrfs/inner/device",
                      ";".join(other_qualification_gaps(rows)))
        for row in selected:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(required_capabilities(recipe), {"host.freebsd-guardian", "fuse.device-access"})
            identity, lock = SimpleNamespace(host_id="freebsd"), {}
            case, inputs, state = SimpleNamespace(recipe=recipe), object(), {}
            with patch("lurker_lab.suites.operations.freebsd_guardian_file_case") as run:
                execute_case(case, {"inputs": inputs, "state": state, "identity": identity,
                                    "archive": Path("/private/archive"), "lock": lock})
                run.assert_called_once_with(case, inputs, identity, state, Path("/private/archive/fixtures") / BITCOIN["sha256"], lock)

    def test_each_original_marker5_session_must_supply_terminal_proof(self):
        request = {"backend": "geli", "filesystem": "btrfs", "product_commit": "1" * 40, "cli_sha256": "2" * 64,
                   "guardian_sha256": "3" * 64}
        initial = {"paper.pdf": BITCOIN["sha256"], "page.txt": hashlib.sha256(PAGE).hexdigest()}
        final = initial | {"page.txt": hashlib.sha256(PAGE + PAGE_APPEND).hexdigest(),
                           "second.txt": hashlib.sha256(SECOND_FILE).hexdigest()}
        commands = [{"action": action, "exit_code": 0, "timed_out": False, "prompts": prompts}
                    for action, prompts in (("create", 2), ("mount", 1), ("unmount", 0), ("mount", 1), ("unmount", 0),
                                            ("mount", 1), ("unmount", 0))]
        for index in (2, 4, 6):
            commands[index]["guardian_close"] = {"guardian_protocol": "freebsd-lkl-guardian-5", "session": f"session-{index}",
                                                   "live_running_query": True, "session_retired": True, "provider_released": True,
                                                   "terminal": {"filesystem": 3, "component_sha256": request["guardian_sha256"],
                                                                "uid": 1001, "state": 7, "flags": 127, "checks": 1023,
                                                                "wait_kind": 1, "wait_value": 0, "sequence": 100,
                                                                "status": [1, 2], "provider": [4, 5, 6, 7], "native_fsid": [7, 8],
                                                                "guardian_pid": 45, "worker_pid": 46}}
        facts = {"os": "FreeBSD", "commit": request["product_commit"], "binary_sha256": request["cli_sha256"],
                 "backend": "geli", "filesystem": "btrfs", "credential": "password", "sudo_cli": True,
                 "source_kind": "file-container", "status": "passed", "mount_remaining": False, "commands": commands,
                 "input_sha256": initial, "write_sha256": initial, "append_sha256": final, "verify_sha256": final,
                 "initial_root_metadata": {"uid": 1001, "gid": 1001, "mode": "0o700"}}
        reported = {"status": "observed", "exit": 0, "facts": facts}
        self.assertEqual(guardian_file_checks(reported, request, 1001, 1001), (True, True, True))
        for field, value in (("session", "session-2"), ("live_running_query", False), ("terminal", {})):
            with self.subTest(field=field):
                altered = deepcopy(reported)
                altered["facts"]["commands"][4]["guardian_close"][field] = value
                self.assertEqual(guardian_file_checks(altered, request, 1001, 1001), (True, False, True))

    def test_administrator_program_only_accepts_the_frozen_regular_file_selection(self):
        compile(administrator_guardian_file_source(), "guardian-admin", "exec")
        request = {"transaction": "1" * 32, "product_commit": "2" * 40, "tools_sha256": "3" * 64,
                   "cli_sha256": "4" * 64, "guardian_sha256": "5" * 64, "backend": "geli", "filesystem": "xfs",
                   "owner": {}, "action": "run", "tools": "/inputs/tools.zip", "pdf": "/inputs/bitcoin.pdf"}
        with patch("lurker_lab.suites.freebsd_guardian_file_admin.guard_owner", return_value={}) as guard:
            self.assertEqual(guardian_file_request(request), {})
            guard.assert_called_once_with({})
            with self.assertRaises(ValueError):
                guardian_file_request(request | {"device": "/dev/da1p1"})
