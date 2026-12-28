import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lurker-env/src"))

from lurker_lab.build.stage import BuildStopped, Stage
from lurker_lab.build.source_check import BuildInputs, source_clean
from lurker_lab.common.records import atomic_json
from lurker_lab.build.workspace import check_space, checkout, observe
from lurker_lab.common.capacity import GIB, RESERVE
from lurker_lab.common.commands import command_environment
from lurker_lab.common.transport.ssh import NATIVE_IDENTITIES
from lurker_lab.common.inventory import HOST_IDS
from lurker_env.environment.profiles import target_profile


class WorkspaceControls(unittest.TestCase):
    def test_final_environment_for_each_build_profile(self):
        for name in HOST_IDS:
            with self.subTest(host=name), tempfile.TemporaryDirectory() as home, \
                 patch("lurker_lab.build.workspace.check", return_value=[]):
                job = Path(home)
                roots = {"cache_root": job / "cache", "temp_root": job / "tmp"}
                host = SimpleNamespace(id=name, tools={})
                identity = SimpleNamespace(system=NATIVE_IDENTITIES[name][0], home=home)
                profile = target_profile(name) | {"minimums": {}}
                _, inputs, _ = observe(job, host, identity, roots, "/bin/python", job, {}, profile=profile)
                actual = command_environment(inputs, build=True)
                self.assertEqual(actual["CARGO_TARGET_DIR"], str(job / "cargo-target"))
                self.assertEqual(actual["TMPDIR"], home)

    def test_invalid_tool_input_blocks_build_preflight(self):
        with tempfile.TemporaryDirectory() as home, patch("lurker_lab.build.workspace.check", return_value=[]), \
             patch("lurker_lab.build.workspace.tool_environment_paths", return_value={"LD_PRELOAD": "foreign"}):
            with self.assertRaisesRegex(BuildStopped, "LD_PRELOAD"):
                observe(Path(home), SimpleNamespace(tools={}), SimpleNamespace(system="Linux", home=home),
                        {"cache_root": home}, "/bin/python", home, {}, profile={"minimums": {}})

    def test_build_uses_login_toolchains_and_workspace_dependency_caches(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        roots = {"cache_root": home / "cache", "temp_root": home / "tmp"}
        login = {"CARGO_HOME": str(home / "cargo"), "RUSTUP_HOME": str(home / "rustup"),
                 "UV_PYTHON_INSTALL_DIR": str(home / "python")}
        with patch.dict(os.environ, login), patch("lurker_lab.build.workspace.check", return_value=[]):
            _, env, _ = observe(home, SimpleNamespace(tools={}), SimpleNamespace(system="Linux", home=home),
                                roots, "/bin/python", home, {}, profile={"minimums": {}})
        self.assertEqual(env["RUSTUP_HOME"], login["RUSTUP_HOME"])
        self.assertEqual(env["UV_PYTHON_INSTALL_DIR"], str(home / "tools/python"))
        self.assertIn(str(home / "tools/bin"), env["PATH"].split(os.pathsep))
        self.assertIn(str(home / "tools/go/bin"), env["PATH"].split(os.pathsep))
        self.assertIn(str(home / "cargo/bin"), env["PATH"].split(os.pathsep))
        self.assertNotIn(str(home / "cache/cargo/bin"), env["PATH"].split(os.pathsep))
        self.assertEqual(env["CARGO_HOME"], str(home / "cache/cargo"))
        self.assertEqual(env["UV_CACHE_DIR"], str(home / "cache/uv"))

    def test_build_can_find_alternate_native_sdks_without_a_setup_receipt(self):
        for target, system in (("dragonflybsd", "DragonFly"), ("freebsd", "FreeBSD"),
                               ("archlinux", "Linux"), ("gentoo", "Linux")):
            path = "/native/" + target + "/bin"
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory, \
                 patch("lurker_lab.build.workspace.check", return_value=[]):
                host = SimpleNamespace(id=target, tools={})
                identity = SimpleNamespace(system=system, home=directory)
                _, env, _ = observe(Path(directory), host, identity, {"cache_root": directory}, "/bin/python", directory, {},
                                    profile={"tool_search": [path], "minimums": {}})
                self.assertIn(path, env["PATH"].split(":"))

    def test_capacity_groups_all_release_consumers_and_reports_shortage(self):
        report = {}
        volume = {"filesystem_device": 5, "free_bytes": 13 * GIB}
        with patch("lurker_lab.common.capacity.volume", return_value=volume), self.assertRaises(BuildStopped) as error:
            check_space("/work", {"cache_root": "/cache"}, "/tmp", {"CARGO_HOME": "/cargo"}, "B04", report)
        self.assertEqual(error.exception.status, "BLOCKED")
        detail = report["capacity"]["B04"]["filesystems"]["5"]
        self.assertEqual(detail["required_bytes"], 13 * GIB + GIB // 2 + RESERVE)
        self.assertEqual(detail["free_bytes"], 13 * GIB)
        for field in ("/work", detail["free_bytes"], detail["required_bytes"]):
            self.assertIn(str(field), str(error.exception))

    def test_release_reuses_fresh_checkout_and_checks_detached_head(self):
        job = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = job / "source"
        (source / ".git").mkdir(parents=True)
        product = {"commit": "a" * 40, "tree": "b" * 40}
        inputs = BuildInputs(source, product, {}, {"CARGO_TARGET_DIR": str(job / "target")}, 1)
        recipe = {"assertions": [dict(id="source-clean", expected=True, comparison="exact")]}
        atomic_json(job / "checkout.json", dict(product, path=str(source), dirty=False))
        (source / ".git/HEAD").write_text(product["commit"])
        stage = Stage(job, "B04", recipe, None)
        source_clean(stage, inputs)
        self.assertEqual(stage.record["checks"][0]["status"], "PASS")
        self.assertFalse(stage.record["commands"])
        (source / ".git/HEAD").write_text("ref: refs/heads/main")
        other = job / "another"
        atomic_json(other / "checkout.json", dict(product, path=str(source), dirty=False))
        with self.assertRaisesRegex(BuildStopped, "source-clean"):
            source_clean(Stage(other, "B04", recipe, None), inputs)

    def test_private_checkout_rejects_changed_lockfile(self):
        with tempfile.TemporaryDirectory() as root:
            job = Path(root)
            product = dict(commit="a" * 40, tree="b" * 40)
            def clone(bundle, path, expected, git_path, deadline):
                self.assertEqual(deadline, "fixed")
                (path / "lurker").mkdir(parents=True)
                (path / "lurker/Cargo.lock").write_bytes(b"changed")
                return dict(product, dirty=False)
            request = dict(operation="test", deadline="fixed", product=product, lockfile_sha256="c" * 64, bundle="fixture")
            with patch("lurker_lab.build.workspace.checkout_source", clone), self.assertRaisesRegex(ValueError, "checkout"):
                checkout(job, request, {"source_root": root}, {"git": "/usr/bin/git"}, {})
