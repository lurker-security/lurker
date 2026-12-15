from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.campaigns import power_worker as worker
from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
from lurker_lab.suites.cases import Case
from lurker_lab.suites.round_reboot import run_reboot_case


class WorkerTests(unittest.TestCase):
    def test_never_dispatches_normal_reboot(self):
        host = SimpleNamespace(id="freebsd", allow_reboot=False, allow_hardware_stress_tests=True)
        checkpoint = {"before": {}, "case_key": worker.power_recipe(host.id)["key"]}
        with tempfile.TemporaryDirectory() as root, \
                patch("lurker_lab.suites.campaigns.power_observer.observe_power_cut", return_value={"status": "BLOCKED"}) as cut, \
                patch("lurker_lab.suites.round_reboot.execute_worker_reboot") as reboot:
            for _ in range(2):
                self.assertEqual(run_reboot_case(Path(root), None, host, {}, None, checkpoint)["status"], "BLOCKED")
            cut.assert_called_once()
            reboot.assert_not_called()
        with self.assertRaises(ValueError):
            campaign_catalog(["macos"], "power-loss")
        with self.assertRaises(ValueError):
            campaign_catalog(["debian"], "power-loss", stress_hosts={"ubuntu"})

    def test_recovery_checks_original_bytes_and_preserves_data_failure(self):
        catalog, rows = campaign_catalog(["debian"], "power-loss", stress_hosts={"debian"})
        row, = [r for r in rows if r["id"] == "C06"]
        cli = "/usr/lib/lurker/bin/lurker"
        state = {"installed": {"path": cli, "files": {cli[1:]: {"sha256": "f"*64}}, "sha256": "e"*64}}
        context = {"identity": SimpleNamespace(uid=1000, host_id="debian", system="Linux"), "state": state,
                   "inputs": SimpleNamespace(tools={"python": "/usr/bin/python3"}, environment={}), "allow_hardware_stress_tests": True}
        observed = {"admin_owned": True, "bytes_match": True}
        self.enterContext(patch("lurker_lab.suites.packages.installed.observe_files", return_value=observed))
        self.enterContext(patch.object(worker, "installed_package_unchanged", return_value=observed))
        self.enterContext(patch.object(worker, "stage_scripts", return_value="script"))
        native_os = self.enterContext(patch.object(worker, "os"))
        native_os.getuid.return_value = native_os.geteuid.return_value = 1000
        for outcome in ("PASS", "FAIL", "BLOCKED"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as root:
                directory = Path(root)
                args = ({"round": "campaign-first"}, row, catalog["recipes"][row["recipe_sha256"]],
                        "a"*64, directory / "results", directory / "cases")
                log = directory / "log"
                command = {"exit": 0, "duration_ms": 1, "published_log": "logs/cli.txt", "log": log, "status": "completed"}
                commands = dict.fromkeys(("create", "mount", "unmount"), {"exit_code": 0, "timed_out": False})
                report = {"run": "campaign-first", "mounted": True, "commands": commands}
                atomic_json(log, report | {"phase": "prepare", "pid": 123,
                                           "ready": {"run": "campaign-first", "sha256": "b"*64}})
                first = Case(*args)
                with patch.object(first, "operation", return_value=command), self.assertRaises(worker.RebootCasePending) as pending:
                    first.run(lambda case: worker.run_power(case, context))
                second = Case(*args, checkpoint=first.checkpoint())
                data = {"file": {"status": "passed", "sha256": "b"*64},
                        "sqlite": {"status": "passed", "row_ids": [1], "integrity": ["ok"],
                                   "row_sha256": ("c" if outcome == "FAIL" else "b") * 64}}
                atomic_json(log, report | {"phase": "recover", "closed": True, "readback": data})
                event = {"status": "BLOCKED", "reason": "no event"} if outcome == "BLOCKED" else {"status": "PASS"}
                with patch.object(second, "operation", return_value=command) as operation:
                    receipt = second.run(lambda case: worker.run_power(
                        case, context, checkpoint={"request": pending.exception.request}, result=event))
                self.assertEqual(receipt["status"], outcome)
                if outcome == "BLOCKED":
                    operation.assert_not_called()
                if outcome == "FAIL":
                    self.assertEqual(receipt["steps"][-1]["id"], "sqlite-integrity-and-rows")
