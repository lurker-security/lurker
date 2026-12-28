import os
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from lurker_env.common.inventory import load_site
from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.transport.ssh import Identity
from lurker_env.environment.profiles import load_profile
from lurker_env.environment.worker import CheckProgress, execute


class WorkerTests(unittest.TestCase):
    def test_progress_reports_observed_counts_without_inventing_the_remaining_total(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checks = CheckProgress([], root)
            checks.append({"id": "first", "status": "ready"})
            checks.extend([{"id": "second", "status": "blocked"}, {"id": "third", "status": "ready"}])
            progress = read_json(root / "progress.json")
            self.assertEqual(progress["detail"], "Checks · 3 checked, 2 ready")
            self.assertEqual(progress["current"], 3)
            self.assertNotIn("total", progress)
            self.assertEqual(len(checks), 3)

    def inputs(self, root, host_id="debian"):
        self.enterContext(patch("lurker_env.environment.worker.subprocess.check_output", return_value=b""))
        host = load_site(Path(__file__).resolve().parents[1] / "conf/site.toml.example").hosts[host_id]
        host = replace(host, roots={name: str(root / name) for name in host.roots})
        identity = Identity(host_id, "Linux", "x86_64", "6.12", "arch" if host_id == "archlinux" else "debian",
                            "" if host_id == "archlinux" else "13", 1001,
                            "/home/tester", "machine-1", "boot-1", "/usr/bin/sudo")
        request = {"host": asdict(host), "identity": identity.record(), "token": "a" * 32, "operation": "setup-test",
                   "profile": load_profile(host_id), "reserve_bytes": 1, "action": "verify",
                   "tools_commit": "b" * 40, "tools_sha256": "c" * 64, "inventory_sha256": "d" * 64,
                   "bootstrap_changes": [], "python": "/usr/bin/python3", "git": "/usr/bin/git"}
        return host, identity, request

    def test_managed_abort_releases_owned_lock_before_configuration(self):
        from lurker_env.common.control import Gate
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, request = self.inputs(root)
            Gate(root).send("abort", 1)
            with (patch("lurker_env.environment.worker.parse_identity", return_value=identity),
                  patch("lurker_env.environment.worker.HostLock") as lock,
                  patch("lurker_env.environment.worker.observe_packages") as packages):
                result = execute(request | {"managed": True}, root)
                self.assertEqual(result["status"], "aborted")
                lock.return_value.release.assert_called_once()
                packages.assert_not_called()
                self.assertFalse((root / "receipt.json").exists())

    def test_verify_reports_compatible_updates_across_boots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, request = self.inputs(root, "archlinux")
            before, after = {"bash": "1", "git": "1"}, {"bash": "1", "git": "2"}
            current = {"manager": "pacman", "packages": after}
            atomic_json(root / "dependency-lock.json", current)
            Path(host.roots["result_root"]).mkdir(mode=0o700)
            atomic_json(Path(host.roots["result_root"]) / "latest-setup.json", {
                "identity": replace(identity, boot="prior").record(), "profile_sha256": request["profile"]["sha256"],
                "dependency_lock": {"packages": before},
                "toolchains": {"go": "old"}, "capabilities": []})
            with patch("lurker_env.environment.worker.parse_identity", return_value=identity), \
                 patch("lurker_env.environment.worker.HostLock"), \
                 patch("lurker_env.environment.worker.sdks.inspect", return_value=(host, [], {})), \
                 patch("lurker_env.environment.worker.age_probe.probe", return_value={"id": "file.age-pq", "status": "ready"}), \
                 patch("lurker_env.environment.worker.gnupg_probe.probe", return_value=[]), \
                 patch("lurker_env.environment.worker.cms_probe.probe", return_value=[]), \
                 patch("lurker_env.environment.worker.observe_packages", return_value=(current, [])), \
                 patch("lurker_env.environment.worker.linux_kernel.probe", return_value=[]), \
                 patch("lurker_env.environment.worker.probe_capabilities", return_value=[]):
                result = execute(request, root)
            records = {item["id"]: item for item in result["receipt"]["capabilities"]}
            self.assertEqual(records["receipt.identity"]["status"], "ready")
            self.assertNotIn("packages.native-cohort", records)
            self.assertNotIn("toolchains.lock", records)
            self.assertEqual(result["receipt"]["package_changes"], {"git": {"before": "1", "after": "2"}})
            self.assertEqual(result["receipt"]["toolchain_changes"], {"go": {"before": "old", "after": None}})

    def test_small_scratch_blocks_before_worker_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host, identity, request = self.inputs(root)
            request["reserve_bytes"] = 2**63
            with patch("lurker_env.environment.worker.parse_identity", return_value=identity), \
                 patch("lurker_env.environment.worker.HostLock") as lock, \
                 patch("lurker_env.environment.worker.observe_packages") as packages:
                result = execute(request, root)
                self.assertEqual(result["status"], "blocked")
                receipt = result["receipt"]
                for field in ("action", "operation", "inventory_sha256", "tools_commit", "tools_sha256"):
                    self.assertEqual(receipt[field], request[field])
                self.assertEqual(receipt["identity"], identity.record())
                self.assertEqual(receipt["changes"], [])
                capacity = next(item for item in receipt["capabilities"] if item["id"] == "host.storage-capacity")
                self.assertEqual(capacity["status"], "blocked")
                packages.assert_not_called()
                lock.return_value.release.assert_called_once()

    def test_verify_requires_a_matching_setup_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host, identity, request = self.inputs(root)
            atomic_json(root / "dependency-lock.json", {"packages": {}})
            with patch("lurker_env.environment.worker.parse_identity", return_value=identity), \
                 patch("lurker_env.environment.worker.HostLock"), \
                 patch("lurker_env.environment.worker.sdks.inspect", return_value=(host, [], {})), \
                 patch("lurker_env.environment.worker.age_probe.probe", return_value={"id": "file.age-pq", "status": "ready"}), \
                 patch("lurker_env.environment.worker.gnupg_probe.probe", return_value=[]), \
                 patch("lurker_env.environment.worker.cms_probe.probe", return_value=[]), \
                 patch("lurker_env.environment.worker.observe_packages", return_value=({"packages": {}}, [])), \
                 patch("lurker_env.environment.worker.probe_capabilities", return_value=[]):
                result = execute(request, root)
                self.assertEqual(result["status"], "blocked")
                self.assertIn("receipt.identity", [record["id"] for record in result["receipt"]["capabilities"]])
                self.assertFalse((Path(host.roots["result_root"]) / "latest-setup.json").exists())

    def test_dragonfly_verifies_the_x11_directory_and_publishes_its_own_capability(self):
        from lurker_env.environment import dragonfly_mapper, x11_directory
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            host, identity, request = self.inputs(root, 'dragonflybsd')
            identity = replace(identity, system='DragonFly', release='6.4.2-RELEASE', distribution='', distribution_release='')
            request['identity'] = identity.record()
            native_lock = {'manager': 'pkg', 'packages': {}}
            atomic_json(root/'dependency-lock.json', native_lock)
            stack.enter_context(patch.dict(os.environ, dict(os.environ)))
            stack.enter_context(patch('lurker_env.environment.worker.HostLock'))
            replacements = {
                'parse_identity': identity, 'measure_resources': ({}, []),
                'sdks.inspect': (host, [], {}), 'observe_packages': (native_lock, []),
                'probe_capabilities': [], 'linux_kernel.probe': [],
                'age_probe.probe': {'id': 'file.age-pq', 'status': 'ready'},
                'gnupg_probe.probe': [], 'cms_probe.probe': [],
            }
            for name, value in replacements.items():
                stack.enter_context(patch('lurker_env.environment.worker.'+name, return_value=value))
            prepare = stack.enter_context(patch.object(x11_directory, 'snapshot', return_value=x11_directory.EXPECTED))
            mapper = stack.enter_context(patch.object(dragonfly_mapper, 'prepare', return_value=([], dragonfly_mapper.EXPECTED)))
            result = execute(request, root)
            prepare.assert_not_called()
            self.assertNotIn('setting.dragonfly.x11-directory', {row['id'] for row in result['receipt']['capabilities']})
            mapper.assert_called_once_with(identity, root, apply=False)
            request['profile']['desktop_tests'] = True
            result = execute(request, root)
            prepare.assert_called_once_with()
            capability = next(row for row in result['receipt']['capabilities'] if row['id'] == 'setting.dragonfly.x11-directory')
            self.assertEqual(capability['status'], 'ready')
            self.assertEqual(capability['observed'], x11_directory.EXPECTED)
            capability = next(row for row in result['receipt']['capabilities'] if row['id'] == 'setting.dragonfly.device-mapper')
            self.assertEqual(capability['status'], 'ready')

    def test_mac_development_activation_keeps_its_verified_python_site_free_of_bytecode(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            host, identity, request = self.inputs(root, "macos")
            identity = replace(identity, system="Darwin", arch="arm64", release="27.2.0", distribution="", distribution_release="")
            request["identity"] = identity.record()
            for path in host.roots.values():
                Path(path).mkdir(mode=0o700)
            development = Path(host.roots["source_root"]) / "development"
            development.mkdir(mode=0o700)
            native_lock = {"manager": "brew", "packages": {}}
            atomic_json(root / "dependency-lock.json", native_lock)
            stack.enter_context(patch.dict(os.environ, dict(os.environ)))
            stack.enter_context(patch("lurker_env.environment.worker.HostLock"))
            stack.enter_context(patch("lurker_env.common.macos.capabilities", return_value=[]))
            stack.enter_context(patch("lurker_env.common.macos_fuse.require_build_library",
                                      side_effect=RuntimeError("Unsafe FUSE build input /usr/local/include")))
            stack.enter_context(patch("lurker_env.common.macos_fuse._verify_macfuse3", return_value=0))
            brew = {"state": "ready", "version": "Homebrew 5.0", "path": "/opt/homebrew/bin/brew"}
            stack.enter_context(patch("lurker_env.environment.homebrew_bootstrap.inspect", return_value=brew))
            replacements = {
                "parse_identity": identity,
                "measure_resources": ({}, []),
                "sdks.inspect": (host, [], {}), "observe_packages": (native_lock, []),
                "probe_capabilities": [], "linux_kernel.probe": [],
                "observe_checkout": {"path": str(development)},
                "age_probe.probe": {"id": "file.age-pq", "status": "ready"},
                "gnupg_probe.probe": [], "cms_probe.probe": [],
            }
            for name, value in replacements.items():
                stack.enter_context(patch("lurker_env.environment.worker." + name, return_value=value))
            stack.enter_context(patch("lurker_env.environment.worker.dmg_runtime.inspect", return_value={
                "id": "build.macos-dmg-runtime", "status": "ready", "observed": {"site": "/private/dmg-site"}}))
            activation = stack.enter_context(patch("lurker_env.environment.worker.activation.prepare", return_value=([], {"id": "development.activation", "status": "ready"})))
            result = execute(request, root)
            observed = {c["id"]: c for c in result["receipt"]["capabilities"]}
            self.assertEqual(observed["macos.homebrew"]["observed"], brew)
            self.assertEqual(observed["macos.homebrew"]["status"], "ready")
            self.assertEqual(observed["macos.fuse-build-inputs"]["status"], "blocked")
            self.assertIn("/usr/local/include", observed["macos.fuse-build-inputs"]["action"])
            self.assertEqual(observed["macos.macfuse3-runtime"]["status"], "ready")
            environment = activation.call_args.args[1]
            self.assertEqual(environment["PYTHONPATH"], "/private/dmg-site")
            self.assertEqual(environment["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertNotIn("PYTHONPATH", result["receipt"]["environment"])


if __name__ == "__main__":
    unittest.main()
