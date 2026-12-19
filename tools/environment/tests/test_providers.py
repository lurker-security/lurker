from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.packages import prepare_packages
from lurker_lab.environment.profiles import bsd_python, for_python, load_profile
from lurker_lab.environment.providers import alternatives


class ProviderTests(unittest.TestCase):
    def test_native_installers_use_the_profile_package_even_with_user_python(self):
        for host, prefix in (("freebsd", "/usr/local/bin"), ("netbsd", "/usr/pkg/bin")):
            profile = load_profile(host) | {"probe_host": SimpleNamespace(id=host, tools={})}
            package = profile["bootstrap"][1]
            self.assertEqual(bsd_python(host), prefix + "/" + package.replace("python3", "python3."))
            with patch("lurker_lab.environment.providers.tool_probe") as probe:
                probe.return_value = {"status": "ready", "observed": {"version": "Python 3.14.0"}}
                self.assertEqual(alternatives(profile, {package: None}), {})

    def test_pkg_sqlite_binding_matches_the_selected_interpreter(self):
        for name in ("freebsd", "dragonflybsd"):
            profile = for_python(load_profile(name), (3, 14, 2))
            self.assertEqual([item for item in profile["packages"] if item.endswith("-sqlite3")], ["py314-sqlite3"])

    def test_alternative_tools_skip_native_transaction_on_both_runs(self):
        profile = load_profile("dragonflybsd") | {
            "packages": ["python312", "py312-sqlite3", "go126", "maven", "boost-libs"],
            "probe_host": SimpleNamespace(id="dragonflybsd", tools={}),
        }
        profile = for_python(profile, (3, 14, 2))

        def probe(name, host, env, args, **kwargs):
            self.assertIn("/usr/local/go127/bin", env["PATH"])
            version = {"go": "go version go1.27.0", "python": "Python 3.14.0", "maven": "Apache Maven 3.9"}[name]
            return {"status": "ready", "observed": {"exit": 0, "version": version, "path": "/opt/bin/" + name}}
        with tempfile.TemporaryDirectory() as root, patch("lurker_lab.environment.packages.package_adapter") as adapter, \
             patch("lurker_lab.environment.providers.tool_probe", side_effect=probe), \
             patch("lurker_lab.environment.packages.command") as command:
            adapter.return_value.installed.side_effect = {"boost-libs": "1.92"}.get
            adapter.return_value.manager = "pkg"
            adapter.return_value.repository_state.return_value = {}
            for _ in range(2):
                lock, changes, missing = prepare_packages(profile, "sudo", root, apply=True)
                self.assertEqual(lock["packages"], {"boost-libs": "1.92"})
                self.assertEqual(set(lock["providers"]), set(profile["packages"][:-1]))
                self.assertFalse(changes or missing)
            command.assert_not_called()
            adapter.return_value.candidate.assert_not_called()

    def test_incomplete_jdk_and_old_go_are_not_alternatives(self):
        profile = load_profile("archlinux") | {"probe_host": SimpleNamespace(id="archlinux", tools={})}
        installed = {"go": None, "jdk-openjdk": None, "fuse3": None}
        with tempfile.TemporaryDirectory() as home, patch("lurker_lab.environment.providers.tool_probe") as probe:
            probe.return_value = {"status": "ready", "observed": {
                "exit": 0, "version": "go version go1.25.1", "java_home": home}}
            self.assertEqual(alternatives(profile, installed), {})
            for name in ("bin/javac", "bin/jlink", "jmods/java.base.jmod"):
                path = Path(home, name)
                path.parent.mkdir(exist_ok=True)
                path.touch(mode=0o700)
            self.assertEqual(set(alternatives(profile, installed)), {"jdk-openjdk"})
