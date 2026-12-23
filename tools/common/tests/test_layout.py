from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS, LAYOUT, load_site
from lurker_lab.common.layout import build_directory, prepare_layout, qa_directory, setup_directory, tool_environment_paths


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base / "site.toml"
        self.text = ('parallel_hosts = 2\noutput_root = "./mother"\n'
                     '[paths]\ncache_root = "objects"\n[defaults]\nbuild_jobs = 2\noutput_root = "~/lab"\n'
                     + "".join(f'[hosts.{name}]\nssh = "qa-{name}"\n' for name in HOST_IDS)
                     + f'output_root = "{self.base}/mac"\n')

    def load(self, text, **options):
        self.path.write_text(text)
        return load_site(self.path, **options)

    def test_shipped_site_sets_every_host_root_and_keeps_source_remote(self):
        example = Path(__file__).resolve().parents[2] / "conf/site.toml.example"
        site = load_site(example)
        base = Path("/srv/build/lurker/workspace")
        self.assertEqual(site.output_root, base)
        self.assertEqual(site.paths, LAYOUT)
        self.assertEqual(set(site.hosts), set(HOST_IDS))
        self.assertNotIn("source_root", site.roots)
        for host in site.selected():
            paths = host.resolved_roots("/different/login")
            native = Path("/opt/srv/build/lurker/workspace") if host.id == "macos" else base
            self.assertEqual(Path(paths.pop("source_root")) / "build-1", native / "source/build-1")
            self.assertEqual({key: Path(value).relative_to(native) for key, value in paths.items()},
                             {key: value.relative_to(base) for key, value in site.roots.items()})

    def test_only_workers_have_source_and_all_stages_share_the_layout(self):
        site = self.load(self.text)
        self.assertEqual(site.output_root, self.base / "mother")
        self.assertEqual(site.fixture_cache, site.output_root / "fixtures")
        self.assertFalse(site.output_root.exists())
        prepare_layout(site.roots)
        self.assertEqual(set(site.roots), set(LAYOUT) - {"source_root"})
        self.assertFalse((site.output_root / "source").exists())
        for host in site.selected():
            home = self.base / host.id
            root = self.base / "mac" if host.id == "macos" else home / "lab"
            paths = host.resolved_roots(str(home))
            prepare_layout(paths, "cache_root")
            self.assertEqual(Path(paths["source_root"]), root / "source")
            self.assertEqual(Path(paths["cache_root"]), root / "objects")
            self.assertEqual({p.name for p in root.iterdir()}, {"objects"})
            self.assertEqual(list(site.output_root.iterdir()), [])
            for entry in root.iterdir():
                self.assertEqual(entry.stat().st_mode & 0o777, 0o700)
            for directory, name in ((setup_directory, "setup-1"), (build_directory, "build-1"),
                                    (qa_directory, "round-1"), (qa_directory, "campaign-2"), (qa_directory, "pilot-3")):
                self.assertEqual(directory(site.roots, name).relative_to(site.output_root),
                                 directory(paths, name).relative_to(root))
        qa = self.load(self.text, package_qa=True)
        for host in qa.selected():
            self.assertEqual(set(host.roots), set(site.roots))

    def test_home_mount_policy_changes_only_the_assigned_qa_job_directory(self):
        text = self.text.replace("[hosts.ubuntu]", "[hosts.ubuntu]\ntest_in_home = true")
        normal = self.load(self.text, package_qa=True)
        qa = self.load(text, package_qa=True)
        self.assertEqual(self.load(text).hosts, self.load(self.text).hosts)
        self.assertEqual(normal.roots, qa.roots)
        for host in qa.selected():
            expected = normal.hosts[host.id].resolved_roots(str(self.base))
            roots = host.resolved_roots(str(self.base))
            if host.id == "ubuntu":
                expected["test_root"] = str(self.base / ".lurker-test")
                with patch.object(Path, "home", return_value=self.base):
                    prepare_layout(roots, "test_root")
                    self.assertEqual(qa_directory(roots, "round-1"), self.base / ".lurker-test/rounds/round-1")
                    self.assertEqual(Path(roots["test_root"]).stat().st_mode & 0o777, 0o700)
                    with self.assertRaisesRegex(ValueError, "one output root"):
                        prepare_layout(roots | {"test_root": str(self.base / "unassigned")})
            self.assertEqual(roots, expected)
        with self.assertRaisesRegex(ValueError, "test_in_home"):
            self.load(text.replace("test_in_home = true", "test_in_home = 1"), package_qa=True)

    def test_reject_escape_overlap_and_unknown_fields_before_provisioning(self):
        for name in ("", "/", "/tmp", "~/path", "..", "../x", "a/b", "Source", "work", "."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load(self.text.replace('"objects"', f'"{name}"'))
        for key in ("work_root", "unknown"):
            with self.assertRaisesRegex(ValueError, "unknown defaults field"):
                self.load(self.text.replace("[defaults]", f'[defaults]\n{key} = "/other"'))
        with self.assertRaisesRegex(ValueError, "output_root"):
            self.load(self.text.replace('output_root = "~/lab"', ""))
        self.assertFalse((self.base / "mother").exists())

    def test_worker_environment_uses_resolved_private_paths(self):
        from lurker_lab.common.commands import BUILD_ENVIRONMENT
        paths = self.load(self.text).hosts["debian"].resolved_roots(str(self.base))
        environment = tool_environment_paths(paths)
        self.assertNotIn("RUSTUP_HOME", environment)
        tools = self.base / "lab/tools"
        self.assertEqual(Path(environment.pop("UV_TOOL_DIR")), tools)
        self.assertEqual(Path(environment.pop("UV_TOOL_BIN_DIR")), tools / "bin")
        self.assertEqual(Path(environment.pop("UV_PYTHON_INSTALL_DIR")), tools / "python")
        self.assertEqual(environment.pop("MAVEN_OPTS"), "-Dmaven.repo.local=" + paths["cache_root"] + "/maven")
        self.assertEqual(Path(environment.pop("HOMEBREW_LOGS")), self.base / "lab/results/homebrew")
        self.assertFalse(set(environment) - BUILD_ENVIRONMENT)
        self.assertEqual(environment.pop("TMPDIR"), paths["temp_root"])
        self.assertEqual(environment.pop("PYTHONDONTWRITEBYTECODE"), "1")
        for path in environment.values():
            self.assertTrue(Path(path).is_relative_to(self.base / "lab/objects"))
        self.assertEqual(tool_environment_paths({"cache_root": "/old"}), {})

    def test_linked_subdirectory_is_rejected(self):
        site = self.load(self.text)
        site.output_root.mkdir(mode=0o700)
        (site.output_root / "objects").symlink_to(self.base, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "private directory"):
            prepare_layout(site.roots)
