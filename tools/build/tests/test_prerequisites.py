import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lurker-env/src"))

from lurker_lab.build import prerequisites, workspace
from lurker_lab.common.inventory import HOST_IDS


FUSE_READY = {"id": "macos.fuse-build-inputs", "observed": {}, "status": "ready", "action": ""}


class ReleasePrerequisitesTests(unittest.TestCase):
    def setUp(self):
        location = TemporaryDirectory()
        self.addCleanup(location.cleanup)
        self.root = Path(location.name)
        self.env = {"PATH": "", "HOME": str(self.root)}
        self.tools = {}
        self.minimums = {"bash": "5", "go": "1.26", "java": 25}
        for target in HOST_IDS:
            for name in sorted(prerequisites.required_tools(target) - self.tools.keys()):
                self.install(name, 'echo "tool 1"')
        self.install("java", f'echo "java.home = {self.root}" >&2\necho \'openjdk version "25.0.1"\' >&2')
        self.install("jlink", 'if [ "$1" = --help ]; then echo "Linking from run-time image enabled"; else echo 25; fi')
        self.install("javac", "echo javac 25")
        self.install("bash", "echo 5.0")
        self.install("go", 'test "$GOTOOLCHAIN" = local && test "$1" = version && echo go version go1.26.1')

    def install(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o700)
        self.tools[name] = str(path)

    def observe(self, target):
        system = {"freebsd": "FreeBSD", "dragonflybsd": "DragonFly", "netbsd": "NetBSD",
                  "openbsd": "OpenBSD", "macos": "Darwin"}.get(target, "Linux")
        rows = prerequisites.check(SimpleNamespace(id=target), SimpleNamespace(system=system),
                                   self.tools, self.env, minimums=self.minimums)
        indexed = {row["id"]: row for row in rows}
        self.assertEqual(len(rows), len(indexed))
        for row in rows:
            self.assertEqual(set(row), {"id", "observed", "status", "action"})
            self.assertEqual(bool(row["action"]), row["status"] == "blocked")
        return indexed

    @patch.object(prerequisites.macos_fuse, "build_capability", return_value=FUSE_READY)
    @patch.object(prerequisites, "packaging_runtime", return_value={"site": "/private/verified"})
    def test_each_package_format_without_install_or_qa_tools(self, packaging, fuse):
        packagers = ["makepkg", "dpkg-deb", "dpkg-deb", "rpmbuild", "rpmbuild", None,
                     "pkg", "pkg_create", "pkg_create", "pkg", "hdiutil"]
        for target, command in zip(HOST_IDS, packagers, strict=True):
            with self.subTest(target=target):
                if command:
                    self.install(command, 'echo unexpected > "$HOME/mutated"')
                rows = self.observe(target)
                if command:
                    self.assertEqual(rows["build.packager"]["observed"]["path"], self.tools[command])
                else:
                    self.assertNotIn("emerge", prerequisites.required_tools(target))
                    self.assertNotIn("build.packager", rows)
                self.assertFalse((self.root / "mutated").exists())
                self.assertEqual([name for name, row in rows.items() if row["status"] != "ready"], [])
        packaging.assert_called_once()
        fuse.assert_called_once()

    @patch.object(prerequisites.macos_fuse, "build_capability", return_value=FUSE_READY)
    @patch.object(prerequisites, "packaging_runtime", return_value={"site": "/private/verified"})
    def test_mac_rustup_discovery_and_explicit_compiler_use_the_probed_tools(self, packaging, fuse):
        host = SimpleNamespace(id="macos", tools=self.tools.copy())
        host.tools.pop("cargo")
        host.tools.pop("clang")
        alternate = self.root / "override"
        alternate.mkdir()
        compiler = alternate / "rustc"
        compiler.write_text("#!/bin/sh\necho rustc explicit\n")
        compiler.chmod(0o700)
        host.tools["rustc"] = str(compiler)
        lookup = shutil.which

        def mac_lookup(name, *, path):
            if name == "clang":
                self.assertLess(path.split(":").index("/native/llvm/bin"), path.split(":").index("/usr/bin"))
                return self.tools["clang"]
            if name == "cargo":
                self.assertIn("/opt/homebrew/opt/rustup/bin", path.split(":"))
                return self.tools["cargo"]
            return lookup(name, path=path)

        with patch.object(shutil, "which", mac_lookup):
            profile = {"minimums": self.minimums, "tool_search": ["/native/llvm/bin", "/opt/homebrew/opt/rustup/bin"]}
            tools, env, _ = workspace.observe(self.root, host, SimpleNamespace(system="Darwin", home=self.root),
                                              {"cache_root": self.root}, sys.executable, self.root, {}, profile=profile)
        for tool in ("cargo", "rustc", "clang"):
            self.assertTrue(Path(shutil.which(tool, path=env["PATH"])).samefile(tools[tool]))
        self.assertEqual(tools["rustc"], str(compiler))

    def test_missing_rust_reports_search_path(self):
        del self.tools["cargo"]
        self.env["PATH"] = str(self.root / "empty")
        self.assertIn(self.env["PATH"], self.observe("debian")["tool.cargo"]["action"])

    def test_bsd_readelf_alias_uses_selected_llvm_binary(self):
        host = SimpleNamespace(id="openbsd", tools=self.tools.copy())
        llvm = self.root / "llvm-readelf"
        Path(host.tools.pop("readelf")).rename(llvm)
        with patch.object(shutil, "which", side_effect=lambda name, path: str(llvm) if name == "llvm-readelf" else None):
            tools, env, _ = workspace.observe(self.root, host, SimpleNamespace(system="OpenBSD", home=self.root),
                                              {"cache_root": self.root}, sys.executable, self.root, {},
                                              profile={"minimums": self.minimums})
        self.assertEqual(tools["readelf"], str(llvm))
        self.assertTrue(llvm.samefile(shutil.which("readelf", path=env["PATH"])))

    def test_linux_checks_all_headers_individually(self):
        self.install("pkg-config", 'if [ "$2" = xkbcommon-x11 ]; then echo unavailable >&2; exit 1; fi\necho 1.2')
        rows = self.observe("debian")
        headers = ["fuse", "fuse3", "xkbcommon", "xkbcommon-x11", "wayland-client", "fontconfig",
                   "libgcrypt", "libargon2", "json-c", "uuid", "devmapper", "popt", "gpg-error"]
        self.assertEqual([key for key in rows if key.startswith("headers.")], ["headers." + name for name in headers])
        for library in headers:
            row = rows["headers." + library]
            self.assertEqual(row["observed"]["argv"][1:], ["--modversion", library])
            self.assertEqual(row["status"], "blocked" if library == "xkbcommon-x11" else "ready")
        self.assertEqual(rows["headers.xkbcommon-x11"]["observed"]["version"], "unavailable")

    def test_missing_or_stale_tool_never_falls_back_to_another_installation(self):
        self.env["PATH"] = str(self.root)
        self.tools["dpkg-deb"] = str(self.root / "missing")
        self.install("go", "echo go version go1.25.9")
        self.install("javac", "echo javac 24")
        self.install("jlink", "echo 25")
        rows = self.observe("ubuntu")
        for name in ("tool.go", "tool.javac", "tool.jlink", "build.packager"):
            self.assertEqual(rows[name]["status"], "blocked")
        self.assertNotIn("JAVA_HOME", self.env)

    def test_bsd_veracrypt_tools_and_library_log(self):
        self.install("pkg-config", 'if [ "$1" = --exists ]; then echo missing >&2; exit 1; fi')
        for target in ("freebsd", "openbsd"):
            with self.subTest(target=target):
                self.tools["yasm"] = None
                rows = self.observe(target)
                self.assertEqual(rows["tool.yasm"]["status"], "blocked")
                self.assertEqual(rows["tool.gmake"]["observed"]["sha256"],
                                 hashlib.sha256(Path(self.tools["gmake"]).read_bytes()).hexdigest())
                libs = rows["bsd-build-libraries"]
                self.assertEqual(libs["observed"]["argv"][1:], ["--exists", "fuse", "libpcsclite"])
                self.assertEqual(libs["observed"]["version"], "missing")
                self.assertEqual(libs["status"], "blocked")

    def test_bsd_probes_are_specific_to_native_release_targets(self):
        for host in ("freebsd", "openbsd"):
            rows = self.observe(host)
            self.assertEqual(rows["bsd-build-libraries"]["observed"]["exit"], 0)
            self.assertEqual(rows["bsd-build-libraries"]["status"], "ready")
            rows = prerequisites.check(host, SimpleNamespace(system=host), self.tools, self.env, minimums={}, source=True)
            self.assertNotIn("bsd-build-libraries", {r["id"] for r in rows})
        self.assertNotIn("bsd-build-libraries", self.observe("debian"))

    def test_dragonfly_vault_build_needs_no_experimental_directory_tools(self):
        rows = self.observe("dragonflybsd")
        for tool in ("go", "jextract", "java", "maven", "yasm"):
            self.assertNotIn("tool." + tool, rows)
        self.assertNotIn("bsd-build-libraries", rows)

    def test_packagers_do_not_depend_on_installer_package_inventory(self):
        with (patch("lurker_env.environment.packages.inventory", side_effect=AssertionError("no package pins")),
              patch("lurker_env.environment.arch_packages.inventory", side_effect=AssertionError("no global lock"))):
            for target in ("archlinux", "openbsd"):
                with self.subTest(target=target):
                    rows = self.observe(target)
                    self.assertEqual(rows["build.packager"]["status"], "ready")
                    self.assertNotIn("tool.openssl", rows)

    def test_netbsd_build_checks_bash_major_instead_of_installer_package(self):
        for version, expected in [("4.4", "blocked"), ("", "blocked"), ("5.0", "ready"),
                                  ("5.3.21", "ready"), ("6.0", "ready")]:
            with self.subTest(version=version):
                self.install("bash", f"echo '{version}'")
                check = self.observe("netbsd")["tool.bash"]
                self.assertEqual(check["status"], expected)
                self.assertEqual(check["observed"]["version"], version)

    def test_netbsd_only_needs_cryfs_and_bash_five(self):
        self.install("bash", "echo 4.4")
        rows = self.observe("netbsd")
        self.assertEqual(rows["tool.bash"]["status"], "blocked")
        for key in ("tool.go", "tool.java", "tool.maven", "bsd-build-libraries"):
            self.assertNotIn(key, rows)

    def test_release_probe_uses_the_dispatch_deadline(self):
        with patch.object(subprocess, "Popen") as launch:
            with self.assertRaises(TimeoutError):
                prerequisites._probe("/bin/git", [], self.env, "2000-01-01T00:00:00Z")
            launch.assert_not_called()
            child = launch.return_value
            child.communicate.side_effect = subprocess.TimeoutExpired(["git"], 2)
            with patch.object(prerequisites, "seconds_left", return_value=2), \
                    patch.object(prerequisites, "stop_group", return_value=True) as stop:
                with self.assertRaisesRegex(RuntimeError, "prerequisite timed out"):
                    prerequisites._probe("/bin/git", [], self.env, "deadline")
                child.communicate.assert_called_once_with(timeout=2)
                stop.assert_called_once_with(child)

    def test_timeout_preserves_child_for_worker_and_never_reports_missing_library(self):
        with patch.object(subprocess, "Popen") as launch, patch.object(prerequisites, "birth_signature", return_value="fixed"):
            child = launch.return_value
            child.pid = 42
            child.communicate.side_effect = subprocess.TimeoutExpired(["pkg-config"], 30, output=b"partial")
            with self.assertRaises(prerequisites.ProbeTimeout) as caught:
                prerequisites._probe("/bin/pkg-config", ["--exists", "fuse", "libpcsclite"], self.env)
            child.communicate.assert_called_once_with(timeout=30)
            child.kill.assert_not_called()
            self.assertEqual(caught.exception.retained["signature"], "fixed")
            self.assertEqual(caught.exception.output, "partial")

    def test_mac_missing_libraries_block_packaging(self):
        with patch.object(prerequisites.macos_fuse, "require_build_library",
                          side_effect=RuntimeError("Unsafe FUSE build input /usr/local/lib")):
            rows = self.observe("macos")
        self.assertEqual(rows["macos.fuse-build-inputs"]["status"], "blocked")
        self.assertIn("/usr/local/lib", rows["macos.fuse-build-inputs"]["action"])
        self.assertEqual(rows["build.macos-dmg-runtime"]["status"], "blocked")
        self.assertNotIn("tool.readelf", rows)

    def test_mac_pinned_private_modules_and_inventory(self):
        site = self.root / "macos-dmg-runtime" / "sdk" / "site-packages"
        alias = "class Alias:\n    def for_file(path): return Alias()\n"
        store = ('from contextlib import nullcontext\nclass DSStore:\n'
                 '    def open(path, mode): return nullcontext({".": {}})\n')
        for name, code in (("ds_store", store), ("mac_alias", alias)):
            version = prerequisites.DMG_VERSIONS[name.replace("_", "-")]
            (site / name).mkdir(parents=True)
            (site / name / "__init__.py").write_text(code)
            metadata = site / (name + "-" + version + ".dist-info")
            metadata.mkdir()
            (metadata / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n")
        env = self.env | {"TMPDIR": str(self.root)}
        runtime = prerequisites.packaging_runtime(sys.executable, env, self.root)
        self.assertEqual(runtime["site"], str(site))
        self.assertFalse(list(self.root.glob("lurker-dmg-runtime-*")))
        unsafe = self.root / "shared"
        unsafe.mkdir()
        unsafe.chmod(0o755)
        self.assertIsNone(prerequisites.packaging_runtime(sys.executable, env | {"TMPDIR": str(unsafe)}, self.root))
        self.assertEqual(runtime["files"], prerequisites.inventory(site))
        self.assertEqual(len(runtime["files"]), 2)
        (site / "mac_alias/__init__.py").write_text(alias + "# changed\n")
        self.assertNotEqual(runtime["files"], prerequisites.inventory(site))
        (metadata / "METADATA").write_text("Name: mac_alias\nVersion: 0.0.0\n")
        self.assertIsNone(prerequisites.packaging_runtime(sys.executable, env, self.root))
        (site / "mac_alias/link").symlink_to(self.root)
        with self.assertRaises(ValueError):
            prerequisites.inventory(site)
