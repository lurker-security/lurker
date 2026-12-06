from pathlib import Path
from dataclasses import replace
import subprocess
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.probes import jdk_tool, resolve_tool, tool_environment, tool_probe


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]

    def test_explicit_missing_tool_cannot_fall_back(self):
        host = replace(self.host, tools={"cargo": "/missing/native/cargo"})
        with patch("shutil.which") as search:
            self.assertIsNone(resolve_tool("cargo", host, tool_environment(host)))
            search.assert_not_called()

    def test_java_requirement_uses_observed_version(self):
        for version, ready in (("openjdk version \"25.0.1\"", True), ("openjdk version \"21.0.2\"", False)):
            with self.subTest(version=version), \
                 patch("lurker_lab.environment.probes.resolve_tool", return_value="/jdk/bin/java"), \
                 patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", version)):
                result = tool_probe("java", self.host, {}, ["-version"], minimum=25)
                self.assertEqual(result["status"], "ready" if ready else "blocked")
                self.assertEqual(result["observed"]["path"], "/jdk/bin/java")

    def test_jdk_tools_follow_the_selected_java_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binaries = root / "jdk/bin"
            binaries.mkdir(parents=True)
            for name in ("java", "javac", "jlink"):
                (binaries / name).write_text("native tool")
                (binaries / name).chmod(0o700)
            alias = root / "java"
            alias.symlink_to(binaries / "java")
            host = replace(self.host, tools={"java": str(alias)})
            self.assertEqual(jdk_tool("jlink", host, tool_environment(host)), str(binaries / "jlink"))


if __name__ == "__main__":
    unittest.main()
