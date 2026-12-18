import unittest

from lurker_lab.suites.planning.execution_order import execution_order
from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog


class StorageCampaignTests(unittest.TestCase):
    def test_one_package_cycle_per_independent_fault_campaign(self):
        for campaign, count in (("full-storage", 6), ("io-error", 3)):
            catalog, rows = campaign_catalog(["debian"], campaign)
            recipes = catalog["recipes"]
            ordered = execution_order(rows, recipes)
            self.assertEqual([ordered[0]["id"], ordered[-1]["id"]], ["B05", "B06"])
            self.assertEqual([recipes[row["recipe_sha256"]]["operation"] for row in ordered[1:-1]],
                             [campaign] * count)
            self.assertEqual(len(set(row["key"] for row in rows)), count + 2)

    def test_forbid_mixed_targets_and_unassigned_faults(self):
        for hosts, name in ((["debian", "gentoo"], "io-error"), (["macos"], "full-storage"),
                            (["debian"], "power-loss")):
            with self.assertRaises(ValueError):
                campaign_catalog(hosts, name)

    def test_staged_scripts_run_without_a_source_checkout(self):
        from pathlib import Path
        import subprocess
        import sys
        import tempfile
        from types import SimpleNamespace
        from lurker_lab.common.records import sha256_file
        from lurker_lab.common.source import package_tools
        from lurker_lab.suites.storage.storage_campaign import stage_campaign
        from test_planner import tool_identity

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "tools.zip"
            package_tools(archive, tool_identity())
            inputs = SimpleNamespace(tools_archive=archive, tools_sha256=sha256_file(archive))
            for name in ("full-storage", "io-error"):
                work = root / name
                work.mkdir()
                script = stage_campaign(inputs, work, name)
                subprocess.run([sys.executable, "-I", "-S", "-B", str(script), "--help"],
                               check=True, cwd=work, stdout=subprocess.DEVNULL)
            inputs.tools_sha256 = "0" * 64
            with self.assertRaises(ValueError):
                stage_campaign(inputs, root, "full-storage")

    def test_io_campaign_never_elevates_operator_python_or_reopens_user_files(self):
        import base64
        import hashlib
        import json
        from unittest.mock import patch
        from lurker_lab.suites.campaigns import campaign_worker as worker

        programs = {name: name.encode() for name in worker._IO_SCRIPTS}
        with (patch.object(worker, 'script_bytes', return_value=programs.items()),
              patch.object(worker, 'administrator_python', return_value='/usr/bin/python3.14')):
            argv, packet = worker.io_program(None, '/usr/bin/sudo')
        self.assertEqual(argv[:8], ['/usr/bin/sudo', '-n', '--', '/usr/bin/python3.14', '-I', '-S', '-B', '-c'])
        compile(argv[8], 'io-administrator', 'exec')
        self.assertEqual({name: base64.b64decode(data) for name, data in json.loads(packet).items()}, programs)
        self.assertEqual(json.loads(argv[9]), {k: hashlib.sha256(v).hexdigest() for k, v in programs.items()})

    def test_fault_and_recovery_are_independent_of_the_reported_status(self):
        import errno
        import hashlib
        from lurker_lab.suites.storage.storage_campaign import verify_fault

        commit, cli = "1" * 40, "2" * 64
        parameters = {"backend": "cryfs", "fault": "io-error"}
        report = {"schema": 1, "backend": "cryfs", "source_commit": commit, "cli_sha256": cli, "status": "passed",
                  "bytes": 64 * 1024**2, "device_errno_observed": True, "fault": {"errno": errno.EIO, "operation": "open"},
                  "recovery": {"sqlite_integrity": "ok",
                               "committed_sha256": hashlib.sha256(b"Committed before the device I/O error.\n").hexdigest(),
                               "resumed_sha256": hashlib.sha256(b"Committed after normal recovery.\n").hexdigest()}}
        self.assertEqual(verify_fault(report, parameters, commit, cli), (True, True))
        self.assertEqual(verify_fault(report | {"recovery": {}}, parameters, commit, cli), (True, False))
        self.assertEqual(verify_fault(report | {"device_errno_observed": False}, parameters, commit, cli), (False, True))
        with self.assertRaises(ValueError):
            verify_fault(report, parameters, commit, "3" * 64)
        parameters["fault"] = "append"
        original = hashlib.sha256(b"committed-before-storage-fault\x00" * 256).hexdigest()
        full = report | {"fault": "append", "installed_package": True, "capacity_bytes": 16777216,
                         "fill_errno": errno.ENOSPC, "write_errno": errno.ENOSPC, "write_error_operation": "fsync",
                         "repair": False, "close_exit": 0, "original_sha256": original, "committed_sha256": original,
                         "committed_baseline_preserved": True, "resumed_commits_preserved": True,
                         "resumed_sha256": hashlib.sha256(b"committed-after-releasing-space\x00" * 256).hexdigest(),
                         "append_prefix_after_reopen": {"matches": True}, "full_close_exit": 1}
        self.assertEqual(verify_fault(full, parameters, commit, cli), (True, False))
        full.update(failure_evidence="archive", full_close_diagnostic="backend close failed")
        self.assertEqual(verify_fault(full, parameters, commit, cli), (True, True))
        self.assertEqual(verify_fault(full | {"write_errno": errno.EIO}, parameters, commit, cli), (False, True))

    def test_cleanup_refuses_open_vault_stacked_or_replaced_backing(self):
        from pathlib import Path
        from unittest.mock import Mock, patch
        from lurker_lab.suites.campaigns.campaign_backing import backing_id, release_backing

        root = Path("/tmp/lurker-folder-fault-example")
        row = f"25 11 0:7 / {root}/backing rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        with patch.object(Path, "read_text", return_value=row):
            original = backing_id(root)
        self.assertEqual(original, ("25", "0:7"))
        for changed in (row + row, row + row.replace("/backing", "/mount"), row.replace("25 ", "30 "),
                        row.replace("tmpfs", "ext4"), row.replace("nodev", "dev")):
            case = Mock(retained=[])
            with patch.object(Path, "read_text", return_value=changed):
                self.assertFalse(release_backing(case, None, {}, {}, root, original))
            case.cleanup_operation.assert_not_called()

    def test_missing_device_tool_blocks_only_injection(self):
        from unittest.mock import Mock, patch
        from lurker_lab.suites.campaigns.campaign_worker import prerequisites
        from lurker_lab.suites.storage.storage_campaign import campaign_recipe
        from lurker_lab.suites.worker import required_capabilities

        case = Mock()
        case.block.side_effect = RuntimeError("blocked")
        with patch("shutil.which", side_effect=lambda name, path: None if name == "dmsetup" else name):
            prerequisites(case, "full-storage", "a" * 40)
            case.block.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "blocked"):
                prerequisites(case, "io-error", "a" * 40)
            case.block.assert_called_once_with("setup", {"capability": "storage-fault-commands", "missing": ["dmsetup"]})
        recipe = campaign_recipe("debian", "io-error", "cryfs", "io-error")
        self.assertEqual(required_capabilities(recipe), {"fuse.device-access"})
