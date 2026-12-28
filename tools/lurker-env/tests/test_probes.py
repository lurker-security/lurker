import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lurker_env.common.inventory import load_site
from lurker_env.environment.probes import (
    jdk_tool,
    ntfs_fallback,
    probe_capabilities,
    resolve_tool,
    tool_environment,
    tool_probe,
)
from lurker_env.environment.profiles import load_profile


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.host = load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").hosts["debian"]

    def test_explicit_missing_tool_cannot_fall_back(self):
        host = replace(self.host, tools={"cargo": "/missing/native/cargo"})
        with patch("shutil.which") as search:
            self.assertIsNone(resolve_tool("cargo", host, tool_environment(host)))
            search.assert_not_called()

    def test_java_requirement_uses_observed_version(self):
        for version, ready in (("openjdk version \"25.0.1\"", True), ("openjdk version \"21.0.2\"", False)):
            with self.subTest(version=version), \
                 patch("lurker_env.environment.probes.resolve_tool", return_value="/jdk/bin/java"), \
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

    def test_cryfs_only_profiles_select_their_own_build_tools(self):
        profile = {"manager": "pkg_add", "rust": "system", "directory_engines": ["cryfs"]}
        self.assertIn("uv", load_profile("openbsd")["packages"])
        identity = SimpleNamespace(system="OpenBSD", release="8.0")
        with patch("lurker_env.environment.probes.tool_probe", return_value={}) as probe, \
             patch("lurker_env.environment.probes.resolve_tool", return_value="/usr/sbin/pkg_create"):
            probe_capabilities(self.host, identity, profile)
        names = [call.args[0] for call in probe.call_args_list]
        self.assertIn("uv", names)
        self.assertNotIn("go", names)
        self.assertNotIn("java", names)
        self.assertNotIn("maven", names)

    def test_native_tool_requirements_match_the_build_target(self):
        with patch("lurker_env.environment.probes.tool_probe", return_value={}) as probe:
            probe_capabilities(self.host, SimpleNamespace(system="NetBSD"), load_profile("netbsd"))
            bash, = [call for call in probe.call_args_list if call.args[0] == "bash"]
            self.assertEqual(bash.kwargs["minimum"], 5)
            probe.reset_mock()
            with patch("lurker_env.environment.probes.jdk_tool", return_value=None):
                probe_capabilities(self.host, SimpleNamespace(system="Darwin"), load_profile("macos"))
            self.assertNotIn("readelf", [call.args[0] for call in probe.call_args_list])

    def test_stable_profiles_omit_experimental_filesystems(self):
        for host, excluded in {
            "freebsd": {"hammer2", "libfsapfs", "fusefs-ext2"},
            "openbsd": {"libfsapfs", "libfsxfs"},
            "netbsd": {"fuse-ext2", "e2fsprogs"},
            "macos": {"e2fsprogs"},
            "ubuntu": {"apfs-dkms", "apfsprogs"},
        }.items():
            with self.subTest(host=host):
                self.assertTrue(excluded.isdisjoint(load_profile(host)["packages"]))

    def test_dragonfly_stable_vault_setup_needs_no_writable_fuse_or_jdk(self):
        profile = load_profile("dragonflybsd")
        self.assertRegex("6.4.2-RELEASE", profile["release_pattern"])
        self.assertEqual(profile["directory_engines"], [])
        self.assertTrue({"jextract", "fusefs-ntfs", "fusefs-ext2", "fusefs-exfat"}.isdisjoint(profile["packages"]))
        identity = SimpleNamespace(system="DragonFly")
        with patch("lurker_env.environment.probes.tool_probe", return_value={"observed": {}, "status": "ready"}) as probe:
            rows = probe_capabilities(self.host, identity, profile)
            self.assertIn("tool.tcplay", [row.get("id") for row in rows])
            self.assertNotIn("tcplay", [call.args[0] for call in probe.call_args_list])
            self.assertNotIn("fuse.device-access", [row.get("id") for row in rows])
            self.assertTrue({"jextract", "java", "maven"}.isdisjoint(call.args[0] for call in probe.call_args_list))

    def test_missing_ntfs3_requires_a_trusted_ntfs_3g_fallback(self):
        kernel = {"id": "kernel.module.ntfs3", "observed": {"error": "unavailable"}, "status": "blocked"}
        with patch.object(Path, "is_file", return_value=False):
            self.assertEqual(ntfs_fallback(kernel), kernel)
        with patch.object(Path, "is_file", return_value=True), patch("os.access", return_value=True), \
             patch("lurker_env.environment.probes.trusted_path") as trusted:
            row = ntfs_fallback(kernel)
            trusted.assert_called_once_with(Path("/usr/bin/ntfs-3g"))
            self.assertEqual(row["status"], "ready")
            self.assertEqual(row["observed"]["ntfs3"], kernel["observed"])

    def test_linux_xkbcommon_does_not_hide_missing_x11_or_wayland_development_inputs(self):
        profile = {'manager': 'apt', 'rust': 'system', 'directory_engines': ['cryfs']}
        identity = SimpleNamespace(system='Linux')
        for absent in ('xkbcommon-x11', 'wayland-client'):
            def native_query(argv, **kwargs):
                failed = argv[-1] == absent
                return subprocess.CompletedProcess(argv, int(failed), '' if failed else '1.0\n', '')

            with self.subTest(absent=absent), \
                    patch('lurker_env.environment.probes.tool_probe', return_value={}), \
                    patch('lurker_env.environment.probes.resolve_tool', return_value='/usr/bin/pkg-config'), \
                    patch('subprocess.run', side_effect=native_query):
                records = probe_capabilities(self.host, identity, profile)
            headers = {item['id']: item for item in records if item.get('id', '').startswith('headers.')}
            self.assertEqual(headers['headers.xkbcommon']['status'], 'ready')
            self.assertEqual(headers['headers.'+absent]['status'], 'blocked')
            other = 'wayland-client' if absent == 'xkbcommon-x11' else 'xkbcommon-x11'
            self.assertEqual(headers['headers.'+other]['status'], 'ready')


if __name__ == "__main__":
    unittest.main()
