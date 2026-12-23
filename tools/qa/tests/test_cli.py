from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from release_fixture import BUILD
from lurker_lab.common.inventory import load_site
from lurker_lab.suites.cli import main
from lurker_lab.suites.planning.qualification_candidates import qualification_candidates


class ReportCommandTests(unittest.TestCase):
    def test_csv_selects_one_pilot_and_cannot_be_combined_with_a_suite(self):
        args = ["all", "--build", BUILD, "--selection", "cases.csv"]
        result = {"round": "pilot-control", "revision": 1, "verdict": "PASS", "counts": {}}
        with (patch("lurker_lab.suites.cli.load_site", return_value="site"),
              patch("lurker_lab.suites.cli.prepare_qa", return_value="archive") as prepare,
              patch("lurker_lab.suites.cli.start_round", return_value=result) as start,
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            self.assertEqual(main(args), 0)
            with self.assertRaises(SystemExit) as stop:
                main(args + ["--suite", "cli"])
            self.assertEqual(stop.exception.code, 64)
            prepare.assert_called_once_with("site", BUILD, suites=("all",), selection=Path("cases.csv"))
            start.assert_called_once_with("archive", "site")

    def test_default_site_is_used_before_dispatch(self):
        for args in (["all", "--build", BUILD], ["abort", "--round", "round-20261207-example"]):
            with (self.subTest(command=args[0]), redirect_stderr(io.StringIO()),
                  patch("lurker_lab.suites.cli.load_site", side_effect=ValueError("missing site")) as load):
                self.assertEqual(main(args), 64)
                load.assert_called_once_with(Path(__file__).resolve().parents[2] / "conf/site.toml", package_qa=True)

    def test_offline_command_selects_recorded_revision_and_returns_fixed_verdict(self):
        for verdict, expected_exit in (("PASS", 0), ("FAIL", 1), ("INCOMPLETE", 2)):
            with self.subTest(verdict=verdict), \
                 patch("lurker_lab.suites.cli.replay_snapshot", return_value={"verdict": verdict}) as replay, \
                 redirect_stdout(io.StringIO()) as output:
                result = main(["report", "--round", "pilot-20261207-example", "--output-root", "/private/lab",
                               "--revision", "2", "--host", "debian"])
                self.assertEqual(result, expected_exit)
                replay.assert_called_once_with(Path("/private/lab/pilot-20261207-example"), 2, "debian")
                self.assertIn(verdict, output.getvalue())

    def test_unsafe_round_or_invalid_evidence_returns_64_without_dispatch(self):
        with patch("lurker_lab.suites.cli.replay_snapshot") as replay, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["report", "--round", "../other", "--output-root", "/private/lab"]), 64)
            replay.assert_not_called()
            replay.side_effect = ValueError("corrupt evidence")
            self.assertEqual(main(["report", "--round", "round-id", "--output-root", "/private/lab"]), 64)

    def test_parser_errors_use_the_invalid_invocation_exit(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["report"])
        self.assertEqual(error.exception.code, 64)

    def test_pilot_uses_an_explicit_build_and_prints_only_the_fixed_summary(self):
        result = {"round": "pilot-control", "revision": 1, "verdict": "INCOMPLETE", "counts": {"planned": 8},
                  "cases": [{"key": "must-remain-in-the-report"}]}
        site = object()
        with patch("lurker_lab.suites.cli.load_site", return_value=site), \
             patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()) as output:
            code = main(["pilot", "--config", "/private/site.toml", "--build", BUILD, "--host", "debian"])
        self.assertEqual(code, 2)
        run.assert_called_once_with(site, BUILD, "debian", suites=["smoke"], cases=[])
        self.assertIn("INCOMPLETE", output.getvalue())
        self.assertNotIn("must-remain-in-the-report", output.getvalue())

    def test_file_selection_uses_the_same_end_to_end_command_and_fixed_exit_codes(self):
        for verdict, expected_exit in (("PASS", 0), ("FAIL", 1), ("INCOMPLETE", 2)):
            result = {"round": "pilot-file", "revision": 1, "verdict": verdict, "counts": {"planned": 23}}
            site = object()
            with self.subTest(verdict=verdict), \
                 patch("lurker_lab.suites.cli.load_site", return_value=site), \
                 patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()):
                code = main(["pilot", "--config", "/private/site.toml", "--build", BUILD,
                             "--host", "debian", "--suite", "file"])
            self.assertEqual(code, expected_exit)
            run.assert_called_once_with(site, BUILD, "debian", suites=["file"], cases=[])

    def test_checkout_arguments_cannot_start_a_qa_worker(self):
        for command in ("all", "run", "pilot"):
            with self.subTest(command=command), patch("lurker_lab.suites.cli.load_site") as load, \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main([command, "--config", "site.toml", "--repo", BUILD, "--commit", "HEAD"])
            self.assertEqual(error.exception.code, 64)
            load.assert_not_called()

    def test_unknown_suite_is_rejected_before_configuration_or_dispatch(self):
        with patch("lurker_lab.suites.cli.load_site") as load, \
             patch("lurker_lab.suites.cli.run_pilot") as run, redirect_stderr(io.StringIO()), \
             self.assertRaises(SystemExit) as error:
            main(["pilot", "--config", "/private/site.toml", "--build", BUILD,
                  "--host", "debian", "--suite", "unknown"])
        self.assertEqual(error.exception.code, 64)
        load.assert_not_called()
        run.assert_not_called()

    def test_frontend_selection_reaches_the_end_to_end_console_runner(self):
        result = {"round": "pilot-frontend", "revision": 1, "verdict": "INCOMPLETE", "counts": {"planned": 11}}
        with patch("lurker_lab.suites.cli.load_site", return_value="site"), \
             patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["pilot", "--config", "/site.toml", "--build", BUILD,
                                   "--host", "debian", "--suite", "frontend"]), 2)
        run.assert_called_once_with("site", BUILD, "debian", suites=["frontend"], cases=[])

    def test_combined_selection_reaches_the_console_runner_without_a_second_build(self):
        result = {"round": "pilot-implemented", "revision": 1, "verdict": "INCOMPLETE", "counts": {"planned": 32}}
        with patch("lurker_lab.suites.cli.load_site", return_value="site"), \
             patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["pilot", "--config", "/site.toml", "--build", BUILD,
                                   "--host", "debian", "--suite", "implemented"]), 2)
        run.assert_called_once_with("site", BUILD, "debian", suites=["implemented"], cases=[])

    def test_all_host_console_command_starts_one_combined_development_round(self):
        result = {"round": "pilot-all", "revision": 1, "verdict": "INCOMPLETE", "counts": {"planned": 321}}
        with patch("lurker_lab.suites.cli.load_site", return_value="site"), \
             patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["pilot", "--config", "/site.toml", "--build", BUILD,
                                   "--host", "all", "--suite", "implemented"]), 2)
        run.assert_called_once_with("site", BUILD, "all", suites=["implemented"], cases=[])

    def test_storage_selection_reaches_the_console_runner(self):
        result = {"round": "pilot-storage", "revision": 1, "verdict": "INCOMPLETE", "counts": {"planned": 9}}
        with patch("lurker_lab.suites.cli.load_site", return_value="site"), \
             patch("lurker_lab.suites.cli.run_pilot", return_value=result) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["pilot", "--config", "/site.toml", "--build", BUILD,
                                   "--host", "debian", "--suite", "storage"]), 2)
        run.assert_called_once_with("site", BUILD, "debian", suites=["storage"], cases=[])

    def test_freebsd_console_dispatches_the_selected_reboot_case(self):
        output = SimpleNamespace(buffer=io.BytesIO())
        with (patch("lurker_lab.suites.cli.load_site", return_value="site"),
              patch("lurker_lab.suites.cli.run_shutdown", return_value={"status": "BLOCKED"}) as run,
              redirect_stdout(output)):
            code = main(["freebsd-shutdown", "--case", "V10", "--config", "/site.toml",
                         "--mountpoint", "/srv/build/lurker/protected/lab/freebsd-shutdown-fixture/test/mount",
                         "--product-commit", "a" * 40, "--cli-sha256", "b" * 64, "--shutdown-reserve", "45"])
        self.assertEqual(code, 2)
        run.assert_called_once_with("site", Path("/srv/build/lurker/protected/lab/freebsd-shutdown-fixture/test/mount"),
                                    "b" * 64, "a" * 40, 45, case_id="V10")
        self.assertIn(b"BLOCKED", output.buffer.getvalue())

    def test_freebsd_console_resumes_with_the_original_inputs(self):
        output = SimpleNamespace(buffer=io.BytesIO())
        args = ["freebsd-shutdown", "--config", "/site.toml", "--resume", "20261212T000000Z-a1b2c3d4"]
        with (patch("lurker_lab.suites.cli.load_site", return_value="site"),
              patch("lurker_lab.suites.cli.resume_shutdown", return_value={"status": "PASS"}) as resume,
              redirect_stdout(output), redirect_stderr(io.StringIO())):
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args + ["--case", "V10"]), 64)
        resume.assert_called_once_with("site", "20261212T000000Z-a1b2c3d4")

    def test_full_run_refuses_incomplete_coverage_before_any_ssh_dispatch(self):
        site = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example", package_qa=True)
        absent = "macos/V01/apple/apfs/inner/device/mixed/cli/passphrase/aes/default"

        def incomplete_candidates(lockfile, registered):
            catalog, rows = qualification_candidates(lockfile, registered)
            self.assertEqual(sum(row["key"] == absent for row in rows), 1)
            return catalog, [row for row in rows if row["key"] != absent]

        with patch("lurker_lab.suites.cli.load_site", return_value=site), \
             patch("lurker_lab.suites.planning.qualification_candidates.qualification_candidates", side_effect=incomplete_candidates), \
             patch("lurker_lab.suites.coordinator.inspect_hosts", side_effect=AssertionError("must reject before SSH")), \
             redirect_stderr(io.StringIO()) as output:
            code = main(["all", "--config", "/private/site.toml", "--build", BUILD])
        self.assertEqual(code, 64)
        self.assertIn("not complete", output.getvalue())
        self.assertIn("1 V01–V03 recipes, starting with " + absent, output.getvalue())

    def test_disabled_suites_and_signature_checks_stop_before_dispatch(self):
        pilot = ["pilot", "--build", BUILD, "--host", "debian", "--suite"]
        with patch("lurker_lab.suites.cli.load_site") as site, redirect_stderr(io.StringIO()):
            for args in (["signatures"], [*pilot, "policy"], [*pilot, "linux-ufs2-namespace"],
                         [*pilot, "freebsd-device-storage"], [*pilot, "desktop"]):
                with self.assertRaises(SystemExit) as stop:
                    main(args)
                self.assertEqual(stop.exception.code, 64)
            site.assert_not_called()


if __name__ == "__main__":
    unittest.main()
