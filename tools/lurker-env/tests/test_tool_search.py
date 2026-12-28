import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lurker_env.common.inventory import load_site
from lurker_env.environment.probes import resolve_tool, tool_environment
from lurker_env.environment.profiles import load_profile


class ToolSearchTests(unittest.TestCase):
    def test_netbsd_searches_the_toolchain_before_its_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native = root / "toolchain/bin"
            native.mkdir(parents=True)
            compiler = native / "rustc"
            compiler.touch(mode=0o700)
            aliases = root / "tool-aliases"
            aliases.mkdir()
            (aliases / "rustc").symlink_to(compiler)
            host = SimpleNamespace(tools={"rustc": str(compiler)})

            for profile, expected in (("netbsd", native), ("freebsd", aliases)):
                with self.subTest(profile=profile):
                    environment = tool_environment(host, {"id": profile}, aliases)
                    directories = environment["PATH"].split(":")
                    self.assertEqual(directories[0], str(expected))
                    self.assertIn(str(aliases), directories)

    def test_system_python_does_not_shadow_the_default_arch_jdk(self):
        host = SimpleNamespace(tools={"python": "/usr/bin/python3"})
        profile = load_profile("archlinux")
        directories = tool_environment(host, profile)["PATH"].split(":")
        self.assertLess(directories.index("/usr/lib/jvm/default/bin"), directories.index("/usr/bin"))
        self.assertEqual(directories.count("/usr/bin"), 1)

    def test_site_tools_precede_profile_search_directories(self):
        host = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["macos"]
        environment = tool_environment(host, {"tool_search": ["/opt/homebrew/opt/openjdk/bin"]})
        directories = environment["PATH"].split(":")
        self.assertLess(directories.index("/opt/homebrew/opt/rustup/bin"), directories.index("/opt/homebrew/opt/openjdk/bin"))

    def test_llvm_readelf_can_satisfy_native_elf_inspection(self):
        with patch("shutil.which", side_effect=[None, "/opt/llvm/bin/llvm-readelf"]):
            self.assertEqual(resolve_tool("readelf", type("Host", (), {"tools": {}})(), {"PATH": "/opt/llvm/bin"}),
                             "/opt/llvm/bin/llvm-readelf")


if __name__ == "__main__":
    unittest.main()
