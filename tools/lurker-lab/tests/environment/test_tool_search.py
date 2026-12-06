from pathlib import Path
from unittest.mock import patch
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.probes import resolve_tool, tool_environment


class ToolSearchTests(unittest.TestCase):
    def test_site_tools_precede_profile_search_directories(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["macos"]
        environment = tool_environment(host, {"tool_search": ["/opt/homebrew/opt/openjdk/bin"]})
        directories = environment["PATH"].split(":")
        self.assertLess(directories.index("/opt/homebrew/opt/rustup/bin"), directories.index("/opt/homebrew/opt/openjdk/bin"))

    def test_llvm_readelf_can_satisfy_native_elf_inspection(self):
        with patch("shutil.which", side_effect=[None, "/opt/llvm/bin/llvm-readelf"]):
            self.assertEqual(resolve_tool("readelf", type("Host", (), {"tools": {}})(), {"PATH": "/opt/llvm/bin"}),
                             "/opt/llvm/bin/llvm-readelf")


if __name__ == "__main__":
    unittest.main()
