"""Script controls only; installed Lurker supplies native L08 acceptance."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseBlocked, CaseFailed
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.linux.linux_create_policy import linux_create_policy, no_private_sessions
from lurker_lab.suites.linux.linux_create_policy_recipe import FILESYSTEMS, REFUSAL, linux_create_policy_recipe
from lurker_lab.suites.schema import plan_row


class LinuxCreatePolicyControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.enterContext(patch("platform.system", return_value="Linux"))
        self.identity = SimpleNamespace(host_id="debian", system="Linux", uid=os.getuid())
        self.inputs = SimpleNamespace(environment={"PATH": "/usr/bin:/bin"})
        self.before = {"valid": True, "mounts": ["original"]}
        self.after = self.before
        self.inventory = self.enterContext(patch("lurker_lab.suites.linux.linux_create_policy.capture_storage",
                                                side_effect=self.observe))
        self.package = self.enterContext(patch("lurker_lab.suites.linux.linux_create_policy.installed_package_unchanged",
                                               return_value={"bytes_match": True, "admin_owned": True}))
        self.admission = self.enterContext(patch("lurker_lab.suites.linux.linux_create_policy.installed_candidate",
                                                 side_effect=self.admit))
        self.diagnostic = True
        self.mutation = None
        self.calls = []

    def observe(self, case, inputs, identity, environment, label, **options):
        return None, self.before if label == "storage-before" else self.after

    def admit(self, case, state):
        case.check("installed-artifact-match", True)
        return "/usr/lib/lurker/bin/lurker"

    def make_case(self, filesystem):
        recipe = linux_create_policy_recipe("debian", filesystem)
        planned = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
        planned.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       assertions=[step["id"] for step in recipe["assertions"]])
        plan_row(planned)
        case = Case({"deadline": utc_text(utc_now() + timedelta(minutes=5))}, planned, recipe, "1" * 64,
                    self.root / filesystem / "results", self.root / filesystem / "work", "2" * 64)
        case.private_operation = lambda label, argv, cwd, environment, inputs, **options: self.refuse(case, argv, environment)
        return case

    def refuse(self, case, argv, environment):
        self.calls.append(argv)
        self.assertEqual(argv[:7], ["/usr/lib/lurker/bin/lurker", "create", "--method",
                                  "veracrypt", "--cipher", "aes", "--filesystem"])
        self.assertEqual(argv[7], case.recipe["parameters"]["filesystem"])
        self.assertEqual(argv[8], "--key-file")
        self.assertEqual(argv[-1], "--size=512MiB")
        key = Path(argv[9])
        self.assertEqual((key.stat().st_mode & 0o777, key.stat().st_size), (0o600, 32))
        runtime = Path(environment["TMPDIR"]) / "lurker-run/userspace"
        runtime.mkdir(mode=0o700, parents=True)
        lock = runtime / "operation.lock"
        lock.touch(mode=0o600)
        if self.mutation == "target":
            Path(argv[-2]).write_bytes(b"unexpected target")
        elif self.mutation == "session":
            (runtime / "unexpected-session").mkdir(mode=0o700)
        elif self.mutation == "key":
            key.write_bytes(b"changed private credential")
        return {"status": "completed", "protocol_valid": True, "exit": 1, "argv": argv,
                "duration_ms": 1, "published_log": "logs/withheld.txt", "diagnostics": {"policy": self.diagnostic}}

    def run_case(self, case):
        with patch("lurker_lab.suites.linux.linux_create_policy.userspace_directory",
                   return_value=case.work / "tmp/lurker-run/userspace"):
            return linux_create_policy(case, self.inputs, self.identity, {})

    def test_all_four_frozen_filesystem_requests_require_specific_refusal_and_verified_cleanup(self):
        for filesystem in FILESYSTEMS:
            case = self.make_case(filesystem)
            self.run_case(case)
            self.assertEqual([step["id"] for step in case.steps], case.planned["assertions"])
            self.assertEqual((case.status, case.cleanup, case.retained), ("PASS", "clean", []))
            self.assertFalse((case.work / "payload").exists())
            self.assertEqual(case.recipe["parameters"]["private_diagnostics"], {"refuse": {"policy": REFUSAL.format(filesystem)}})
            self.assertFalse(case.recipe["parameters"]["device_case_included"])

    def test_nonzero_exit_without_the_policy_diagnostic_fails_and_preserves_its_first_assertion(self):
        case = self.make_case("apfs")
        self.diagnostic = False
        with self.assertRaises(CaseFailed):
            self.run_case(case)
        self.assertEqual(case.steps[-1]["id"], "refuse-diagnostic")
        self.assertEqual((case.status, case.cleanup), ("FAIL", "clean"))

    def test_created_target_or_session_or_changed_key_is_retained_without_deleting_evidence(self):
        for filesystem, mutation in zip(FILESYSTEMS, ("target", "session", "key")):
            case = self.make_case(filesystem)
            self.mutation = mutation
            with self.subTest(mutation=mutation), self.assertRaises(CaseFailed):
                self.run_case(case)
            self.assertEqual(case.cleanup, "retained")
            self.assertTrue(case.retained)
            self.assertTrue((case.work / "payload").is_dir())

    def test_changed_native_inventory_cannot_be_cleaned_or_reported_as_pass(self):
        case = self.make_case("ufs1")
        self.after = {"valid": True, "mounts": ["unexpected"]}
        with self.assertRaises(CaseFailed):
            self.run_case(case)
        self.assertEqual(case.steps[-1]["id"], "native-inventory-restored")
        self.assertEqual(case.cleanup, "retained")
        self.assertTrue((case.work / "payload").is_dir())

    def test_unavailable_initial_inventory_blocks_before_any_product_request(self):
        case = self.make_case("apfs")
        self.before = {"valid": False}
        with self.assertRaises(CaseBlocked):
            self.run_case(case)
        self.assertEqual(self.calls, [])

    def test_unrelated_hosts_or_filesystems_cannot_select_a_refusal_recipe(self):
        for host, filesystem in (("macos", "apfs"), ("freebsd", "ufs2"), ("debian", "btrfs")):
            with self.assertRaises(ValueError):
                linux_create_policy_recipe(host, filesystem)

    def test_only_a_missing_runtime_counts_as_absent(self):
        with patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=str(self.root))):
            self.assertTrue(no_private_sessions())
            (self.root / ".lurker").symlink_to(self.root)
            self.assertFalse(no_private_sessions())
        with patch("lurker_lab.suites.linux.linux_create_policy.userspace_directory", return_value=self.root), \
                patch("os.open", side_effect=PermissionError()):
            self.assertFalse(no_private_sessions())

    def test_only_an_identified_unrelated_volume_can_remain(self):
        self.enterContext(patch("lurker_lab.suites.linux.linux_create_policy.userspace_directory",
                                return_value=self.root))
        volume = self.root / "volume-user"
        volume.mkdir(mode=0o700)
        record = volume / "session.json"
        self.assertFalse(no_private_sessions("/case"))
        record.touch(mode=0o600)
        record.write_bytes(json_bytes(dict(source="/user", mountpoint="/view", source_device=5, source_inode=7)))
        self.assertTrue(no_private_sessions("/case", "/target", identity=(5, 9)))
        self.assertFalse(no_private_sessions("/user"))
        self.assertFalse(no_private_sessions("/case", "/view"))
        self.assertFalse(no_private_sessions("/case", identity=(5, 7)))

    def test_session_probe_rejects_a_socket_or_symlink_instead_of_an_empty_operation_lock(self):
        runtime = self.root / "lurker-run/userspace"
        runtime.mkdir(mode=0o700, parents=True)
        lock = runtime / "operation.lock"
        self.enterContext(patch("lurker_lab.suites.linux.linux_create_policy.userspace_directory",
                                return_value=runtime))
        lock.symlink_to(self.root / "unrelated")
        self.assertFalse(no_private_sessions())
        lock.unlink()
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(lock))
            self.assertFalse(no_private_sessions())
