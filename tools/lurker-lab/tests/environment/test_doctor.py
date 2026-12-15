from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.inspection import inspect_native
from lurker_lab.environment.profiles import load_profile


EXAMPLE = Path(__file__).resolve().parents[2] / "examples/site.toml"


class DoctorTests(unittest.TestCase):
    def test_read_only_inspection_does_not_require_a_prior_setup(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            host = load_site(EXAMPLE).hosts["debian"]
            host = replace(host, roots={name: str(root / name) for name in host.roots})
            identity = Identity("debian", "Linux", "x86_64", "6.1", "debian", "13", 500, directory, "m", "b", "sudo")
            profile = load_profile(host.id) | {"packages": ["bash", "libfuse-dev"]}
            tools = {"python": "/opt/python", "git": ""}
            stack.enter_context(patch.dict(os.environ))
            stack.enter_context(patch("lurker_lab.environment.inspection.inventory",
                                      return_value=({"bash": "5.3", "libfuse-dev": None}, None)))
            stack.enter_context(patch("lurker_lab.environment.resources.measure", return_value=({}, [])))
            forbidden = [stack.enter_context(patch("lurker_lab.environment.worker." + name))
                         for name in ("HostLock", "prepare_packages", "checkout_source", "private_directory")]
            probes = {
                "sdks.prepare": (host, [], [], {}), "tool_aliases.prepare": ([], {"id": "alias", "status": "ready"}, None),
                "probe_capabilities": [], "linux_kernel.probe": [], "report_runtime.prepare": (None, [], {"id": "report"}),
                "prepare_formatter": ([], {}), "age_probe.probe": {}, "gnupg_probe.probe": [], "cms_probe.probe": [],
            }
            mocks = {name: stack.enter_context(patch("lurker_lab.environment.worker." + name, return_value=value))
                     for name, value in probes.items()}
            result = inspect_native(host, identity, profile, tools, root)
            self.assertIsNone(result["accepted_receipt"])
            self.assertEqual([item["package"] for item in result["proposed"]], ["libfuse-dev"])
            self.assertIn("development.activation", [c.get("id") for c in result["capabilities"]])
            for name in ("sdks.prepare", "tool_aliases.prepare", "report_runtime.prepare", "prepare_formatter"):
                self.assertIs(mocks[name].call_args.kwargs["apply"], False)
            for method in forbidden:
                method.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])
            mocks["sdks.prepare"].side_effect = ValueError("bad SDK")
            result = inspect_native(host, identity, profile, tools, root)
            self.assertEqual(result["capabilities"][-1]["status"], "blocked")
            self.assertEqual(result["capabilities"][-1]["action"], "bad SDK")
            self.assertEqual(len(result["proposed"]), 1)
