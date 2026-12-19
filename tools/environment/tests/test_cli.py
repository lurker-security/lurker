import contextlib
from dataclasses import replace
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.cli import main, run


class CLITests(unittest.TestCase):
    def test_default_site_is_used_before_dispatch(self):
        with patch("lurker_lab.environment.cli.load_site", side_effect=ValueError("missing site")) as load, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["inspect"]), 64)
        load.assert_called_once_with(Path(__file__).resolve().parents[2] / "conf/site.toml")

    def test_release_selection_uses_the_profile_and_accepts_native_maintenance_updates(self):
        from lurker_lab.common.dependencies import check_release
        from lurker_lab.environment.profiles import load_profile

        for name, release in (("dragonflybsd", "6.4-RELEASE"), ("freebsd", "15.2-RELEASE-p1"), ("netbsd", "11.1")):
            check_release(load_profile(name), SimpleNamespace(system="BSD", host_id=name, release=release))
        with self.assertRaisesRegex(ValueError, "target profile"):
            check_release(load_profile("dragonflybsd"),
                          SimpleNamespace(system="DragonFly", host_id="dragonflybsd", release="6.4-DEVELOPMENT"))

    def test_invalid_site_and_host_stop_before_ssh(self):
        example = Path(__file__).resolve().parents[2] / "conf/site.toml.example"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site.toml"
            path.write_text(example.read_text().replace("build_jobs = 2", "unknown = true\nbuild_jobs = 2"))
            with patch("lurker_lab.environment.cli.inspect_hosts") as inspect, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["inspect", "--config", str(path)]), 64)
                inspect.assert_not_called()
            with patch("lurker_lab.environment.cli.inspect_hosts") as inspect, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["inspect", "--config", str(example), "--host", "missing"]), 64)
                inspect.assert_not_called()

    def test_invalid_command_returns_usage_exit(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["inspect", "--unknown-option"])
        self.assertEqual(error.exception.code, 64)

    def test_recovery_requires_an_explicit_host(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["recover", "--config", "/tmp/site.toml", "--operation", "setup-id"])
        self.assertEqual(error.exception.code, 64)

    def test_new_setup_outputs_are_private_before_qualification_uses_them(self):
        example = Path(__file__).resolve().parents[2] / "conf/site.toml.example"
        with tempfile.TemporaryDirectory() as temporary:
            site = replace(load_site(example), output_root=Path(temporary) / "new-private-output")
            args = SimpleNamespace(resume=None, action="verify")
            identity = {"commit": "a" * 40, "files": {"environment/worker.py": "setup", "suites/worker.py": "qa"}}
            with patch("lurker_lab.environment.cli.tools_identity", return_value=identity), \
                 patch("lurker_lab.environment.cli.package_tools", return_value={"sha256": "b" * 64, "bytes": 1}) as package, \
                 patch("lurker_lab.environment.cli.operation_id", return_value="private-output-control"), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(run(args, site, [site.hosts["debian"]], {}, {"debian": "offline control"}), 2)
            self.assertEqual(package.call_args.args[1]["files"], {"environment/worker.py": "setup"})
            operation = site.roots["setup_root"] / "private-output-control"
            self.assertTrue((operation / "results.json").is_file())
            self.assertEqual(set(site.output_root.iterdir()), {site.roots["setup_root"]})
            for path in (site.output_root, operation, site.roots["setup_root"]):
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
