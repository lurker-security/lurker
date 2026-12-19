from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.inventory import load_site
from lurker_lab.environment import age_sdk, dragonfly_sdk
from lurker_lab.environment.profiles import load_profile


class DragonFlySDKTests(unittest.TestCase):
    def setUp(self):
        self.profile = load_profile("dragonflybsd")
        site = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example")
        self.host = replace(site.hosts["dragonflybsd"], tools={"go": "/native/go"})
        self.identity = SimpleNamespace(system="DragonFly")

    def test_builds_selected_commands_once_and_verifies_cached_files(self):
        def build(name, argv, env, journal, *, source):
            self.assertEqual(argv[:3], ["/native/go", "install", "-trimpath"])
            self.assertEqual(env["GOSUMDB"], "sum.golang.org")
            self.assertEqual(env["GOTOOLCHAIN"], "local")
            for tool in (("age", "age-keygen") if name == "sdk-age" else ("direnv",)):
                path = Path(env["GOBIN"]) / tool
                path.write_text("#!/bin/sh\necho '-pq'\n")
                path.chmod(0o700)
            return source["packages"]

        self.assertFalse({"age", "direnv"}.intersection(self.profile["packages"]))
        with tempfile.TemporaryDirectory() as root, patch.object(dragonfly_sdk, "resolve_tool", return_value=None), \
                patch.object(dragonfly_sdk, "command", side_effect=build) as command:
            args = self.host, self.identity, self.profile, Path(root) / "cache", root
            tools, steps, checks = dragonfly_sdk.prepare(*args, apply=False)
            self.assertEqual((tools, steps, checks[0]["status"]), ({}, [], "blocked"))
            self.assertFalse((Path(root) / "cache").exists())
            tools, steps, checks = dragonfly_sdk.prepare(*args, apply=True)
            selected = inputs("setup")["dragonfly"]
            age, direnv = selected["age"], selected["direnv"]
            self.assertEqual(steps, [[f"filippo.io/age/cmd/age@v{age}", f"filippo.io/age/cmd/age-keygen@v{age}"],
                                     [f"github.com/direnv/direnv/v2@v{direnv}"]])
            self.assertEqual(checks[0]["status"], "ready")
            host = replace(self.host, tools=self.host.tools | tools)
            self.assertEqual(age_sdk.prepare(host, *args[1:], apply=False)[2][0]["status"], "ready")
            for apply in (True, False):
                self.assertEqual(dragonfly_sdk.prepare(*args, apply=apply), (tools, [], checks))
            self.assertEqual(command.call_count, 2)
            Path(tools["age-keygen"]).write_text("changed")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                dragonfly_sdk.prepare(*args, apply=True)

    def test_explicit_site_tools_are_not_replaced(self):
        host = replace(self.host, tools={"age": "/missing", "direnv": "/missing"})
        with patch.object(dragonfly_sdk, "install") as install:
            tools, _, checks = dragonfly_sdk.prepare(host, self.identity, self.profile, None, None, apply=True)
            install.assert_not_called()
            self.assertEqual((tools, checks[0]["status"]), ({}, "blocked"))
