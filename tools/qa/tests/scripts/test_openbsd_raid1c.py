"""Pure safety checks for the opt-in CLI suite; no native storage operations."""
import importlib.util
from pathlib import Path
import unittest
import time
import struct
import tempfile
from lurker_lab.common.scratch import scratch_root
from types import SimpleNamespace
from unittest import mock

SPEC = importlib.util.spec_from_file_location("openbsd_raid1c_conformance", Path(__file__).parents[2] / "cases/test-openbsd-raid1c.py")
SUITE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUITE)


class Raid1cHarnessTests(unittest.TestCase):
    def test_owned_resource_scope_resists_prefix_and_parent_traversal(self):
        root = Path("/tmp/lurker/lurker-owned")
        self.assertTrue(SUITE.contains_owned_path({"mirror": {"members": [{"path": str(root / "member")}] }}, root))
        for outside in ["/tmp/lurker/lurker-owned-other/member", "/tmp/lurker/lurker-owned/../foreign", "/critical", "relative"]:
            self.assertFalse(SUITE.contains_owned_path({"source": outside}, root))

    def test_quiet_window_gate_rejects_foreign_arrays_and_raw_vnodes(self):
        idle = {"vnconfig": "vnd0: not in use\nvnd1: not in use\n", "bioctl": "", "sessions": {}}
        SUITE.require_idle(idle)
        for delta in [{"vnconfig": "vnd0: covering /foreign.img on sd0a, inode 42\n"},
                      {"bioctl": "softraid0 0 Online 1 sd1 CRYPTO"}, {"sessions": {"owned.json": {}}},
                      {"vnconfig": "unrecognized response"}]:
            with self.subTest(delta=delta), self.assertRaises(AssertionError):
                SUITE.require_idle(dict(idle, **delta))

    def test_cli_modes_keep_degraded_recovery_explicit(self):
        argv = SUITE.arguments("/owned/lurker", "create", "/tmp/source", peer="/tmp/peer")
        self.assertIn("--member", argv)
        self.assertNotIn("--degraded", argv)
        mount = SUITE.arguments("/owned/lurker", "mount", "/tmp/peer", kind="raid1c", degraded=True, mountpoint="/tmp/mnt")
        self.assertIn("--degraded", mount)
        self.assertEqual(mount[mount.index("--method") + 1], "raid1c")
        auto = SUITE.arguments("/owned/lurker", "mount", "/tmp/source", mountpoint="/tmp/mnt")
        self.assertNotIn("--degraded", auto)
        self.assertNotIn("--method", auto)
        with self.assertRaises(ValueError):
            SUITE.arguments("/owned/lurker", "mount", "/tmp/source")

    def test_close_can_identify_a_missing_logical_primary_without_statting_it(self):
        suite = object.__new__(SUITE.MirrorSuite)
        suite.options = SimpleNamespace(binary=Path("/owned/lurker"), size_gb="0.125")
        suite.mountpoint = Path("/tmp/lurker/lurker-owned/mounted")
        suite.cli = mock.Mock()
        suite.footprint = lambda: {"vnconfig": "vnd0: not in use\n", "bioctl": "", "sessions": {}}
        missing = Path("/tmp/lurker/lurker-owned/missing-primary.img")
        with mock.patch.object(SUITE.os.path, "ismount", return_value=False):
            suite.close(target=missing)
        self.assertEqual(suite.cli.call_args.args[0][-1], str(missing))
        self.assertFalse(suite.mounted)

    def test_o03_observes_duplicate_member_refusal_with_same_source(self):
        suite = object.__new__(SUITE.MirrorSuite)
        suite.options = SimpleNamespace(binary=Path("/owned/lurker"), size_gb="0.125")
        suite.source = Path("/tmp/lurker/lurker-owned/primary.img")
        suite.other_mount = Path("/tmp/lurker/lurker-owned/other")
        suite.password = b"private test password"
        suite.guarded_rejection = mock.Mock()
        suite.duplicate_member()
        argv = suite.guarded_rejection.call_args.args[0]
        self.assertEqual(argv[2:], ["mount", "--method", "raid1c", "--member", str(suite.source),
                                    str(suite.source), str(suite.other_mount)])
        self.assertEqual(suite.guarded_rejection.call_args.kwargs["password"], suite.password)
        self.assertEqual(suite.guarded_rejection.call_args.kwargs["diagnostic"],
                         "members must have distinct, non-empty paths")

    def test_o01_binds_online_members_to_the_owned_native_array(self):
        listing = ("Volume Status Size Device\n"
                   "softraid0 0 Online 1000 sd1 RAID1C\n"
                   " 0 Online 1000 0:0.0 noencl <vnd0a>\n"
                   " 1 Online 1000 0:1.0 noencl <vnd1a>\n")
        members = {"0": "vnd0a", "1": "vnd1a"}
        self.assertTrue(SUITE.healthy_mirror(listing, "sd1", members))
        for wrong in (listing.replace("sd1", "sd2"), listing.replace("softraid0 0 Online", "softraid0 0 Degraded"),
                      listing.replace("1 Online", "1 Offline"), listing.replace("1 Online", "0 Online"),
                      listing.replace("vnd1a", "vnd0a"), listing.replace("RAID1C", "CRYPTO")):
            with self.subTest(wrong=wrong):
                self.assertFalse(SUITE.healthy_mirror(wrong, "sd1", members))

    def test_o03_detects_publication_by_rejected_crypto_create(self):
        with tempfile.TemporaryDirectory() as root:
            suite = object.__new__(SUITE.MirrorSuite)
            suite.root = Path(root)
            suite.options = SimpleNamespace(binary=Path("/owned/lurker"), size_gb="0.125")
            suite.source = suite.root / "primary"
            suite.peer = suite.root / "peer"
            suite.descriptor = suite.root / "descriptor"
            suite.other_mount = suite.root / "other"
            suite.held = None
            suite.footprint = lambda: {}

            def refuse_after_publication(argv, *, expected, password):
                self.assertFalse(expected)
                self.assertIsNone(password)
                self.assertEqual(argv[2:5], ["create", "--method", "softraid"])
                keyfile = Path(argv[argv.index("--key-file") + 1])
                self.assertEqual(keyfile.read_bytes(), bytes(range(32)))
                self.assertEqual(keyfile.stat().st_mode & 0o777, 0o600)
                # Detect even a dangling link published at the new target.
                target = Path(argv[argv.index("--size") - 1])
                self.assertEqual(target.parent, suite.root)
                target.symlink_to(suite.root / "absent")

            suite.cli = refuse_after_publication
            with self.assertRaisesRegex(AssertionError, "changed member/descriptor bytes or identity"):
                suite.crypto_keyfile()

    def test_o02_restores_either_held_member_only_at_its_vacant_path(self):
        with tempfile.TemporaryDirectory() as root:
            suite = object.__new__(SUITE.MirrorSuite)
            suite.source = Path(root) / "primary"
            suite.peer = Path(root) / "secondary"
            for member in (suite.source, suite.peer):
                with self.subTest(member=member):
                    suite.held = Path(root) / "held"
                    suite.held.write_bytes(b"member")
                    suite.held_member = member
                    member.symlink_to(Path(root) / "absent")
                    with self.assertRaisesRegex(AssertionError, "no vacant original pathname"):
                        suite.restore_held_member()
                    self.assertEqual(suite.held.read_bytes(), b"member")
                    member.unlink()
                    suite.restore_held_member()
                    self.assertIsNone(suite.held)
                    self.assertIsNone(suite.held_member)
                    self.assertEqual(member.read_bytes(), b"member")

    def test_o02_checks_ordinary_open_and_each_explicit_survivor_before_restore(self):
        for survivor in ("primary", "secondary"):
            with self.subTest(survivor=survivor), tempfile.TemporaryDirectory() as directory:
                suite = object.__new__(SUITE.MirrorSuite)
                suite.root = Path(directory)
                suite.source, suite.peer, suite.mountpoint = (suite.root / name for name in ("primary", "secondary", "mnt"))
                suite.source.write_bytes(b"primary")
                suite.peer.write_bytes(b"secondary")
                suite.options = SimpleNamespace(binary=Path("/owned/lurker"), size_gb="0.125")
                suite.password = b"fixture passphrase"
                suite.footprint = lambda: {"vnconfig": "vnd0: not in use\n", "bioctl": "", "sessions": {}}
                present = suite.root / survivor
                missing = suite.peer if survivor == "primary" else suite.source
                calls = []

                def while_held(action):
                    self.assertTrue(present.is_file())
                    self.assertFalse(missing.exists())
                    self.assertEqual(suite.held.read_bytes(), missing.name.encode())
                    calls.append(action)

                suite.guarded_rejection = mock.Mock(side_effect=lambda *args, **kwargs: while_held("refused"))
                suite.mount = mock.Mock(side_effect=lambda **kwargs: while_held("opened"))
                suite.degraded_status = lambda label: while_held(label)
                suite.verify = lambda: while_held("payload")
                suite.close = lambda: while_held("closed")
                suite.degraded_recovery(survivor)
                ordinary = suite.guarded_rejection.call_args.args[0]
                self.assertEqual(ordinary[2:], ["mount", str(suite.source), str(suite.mountpoint)])
                suite.mount.assert_called_once_with(source=present, kind="raid1c", degraded=True)
                self.assertEqual(calls, ["refused", "opened", f"{survivor}-survives", "payload", "closed"])
                self.assertEqual(missing.read_bytes(), missing.name.encode())

    def test_descriptor_stays_absent_until_the_explicit_mount_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suite = object.__new__(SUITE.MirrorSuite)
            suite.descriptor, suite.peer, suite.mountpoint = (root / name for name in ("descriptor", "peer", "mnt"))
            suite.descriptor.write_bytes(b"original descriptor")
            suite.mountpoint.mkdir()
            (suite.mountpoint / "profile 密碼.bin").write_bytes(b"committed")
            suite.result = {}
            suite.password = b"fixture passphrase"
            suite.footprint = lambda: {"vnconfig": "vnd0: not in use\n", "bioctl": "", "sessions": {}}
            suite.records = lambda: {}
            suite.command = mock.Mock(return_value=["lurker", "mount"])
            calls = []

            def while_held(action):
                self.assertFalse(suite.descriptor.exists())
                self.assertEqual((root / "held descriptor.json").read_bytes(), b"original descriptor")
                calls.append(action)

            suite.guarded_rejection = mock.Mock(side_effect=lambda *args, **kwargs: while_held("auto refused"))
            suite.mount = mock.Mock(side_effect=lambda *args, **kwargs: while_held("explicit open"))
            suite.healthy_status = lambda: while_held("both members")
            suite.verify = lambda: while_held("payload")
            suite.close = lambda: while_held("normal close")
            suite.absent_descriptor_diagnostic()
            suite.mount.assert_called_once_with(kind="raid1c", peer=suite.peer)
            self.assertEqual(calls, ["auto refused", "explicit open", "both members", "payload", "normal close"])
            self.assertEqual(suite.descriptor.read_bytes(), b"original descriptor")
            self.assertEqual(suite.result["restored_descriptor_sha256"], SUITE.BASE.file_hash(suite.descriptor))
            self.assertEqual(suite.result["explicit_sha256"], SUITE.BASE.file_hash(suite.mountpoint / "profile 密碼.bin"))

    def test_failure_preservation_does_not_launch_cleanup_commands(self):
        suite = object.__new__(SUITE.MirrorSuite)
        suite.options = SimpleNamespace(preserve_failure=True)
        suite.mountpoint = Path("/tmp/lurker/lurker-owned/mounted")
        suite.other_mount = Path("/tmp/lurker/lurker-owned/other")
        suite.result = {"status": "running", "started": time.time(), "cases": []}
        suite.save = mock.Mock()
        attempted = []
        def fail_first(name, _function):
            attempted.append(name)
            suite.result["cases"].append({"status": "failed"})
            raise AssertionError("synthetic failure before storage")
        suite.case = fail_first
        with mock.patch.object(SUITE.os.path, "ismount", return_value=False):
            result = suite.run()
        self.assertEqual(attempted, ["quiet-native-window"])
        self.assertEqual(result["cleanup_policy"], "preserved-on-failure")
        self.assertEqual(result["status"], "failed")

    def test_optimized_owner_workload_stops_before_touching_the_mount(self):
        with self.assertRaisesRegex(RuntimeError, "active assertions"):
            exec(compile(SUITE.USER_WORKLOAD, "owner-workload", "exec", optimize=1), {})

    def test_invoking_owner_context_is_explicit_only_on_create(self):
        suite = object.__new__(SUITE.InvokingOwnerSuite)
        suite.options = SimpleNamespace(binary=Path("/owned/lurker"), size_gb="0.125")
        suite.owner = SimpleNamespace(pw_uid=1300, pw_gid=1300)
        suite.source = Path("/tmp/lurker/lurker-owned/primary.img")
        suite.peer = Path("/tmp/lurker/lurker-owned/peer.img")
        create = suite.create_args()
        self.assertEqual(create[:3], ["/usr/bin/env", "SUDO_UID=1300", "SUDO_GID=1300"])
        self.assertIn("--member", create)
        mount = suite.command("mount", mountpoint=Path("/tmp/lurker/lurker-owned/mnt"))
        self.assertNotIn("/usr/bin/env", mount)
        self.assertFalse(any("SUDO_UID" in argument for argument in mount))
        compile(SUITE.USER_WORKLOAD, "normal-user-workload.py", "exec")

    def test_firefox_requires_the_invoking_owner_fixture(self):
        with tempfile.TemporaryDirectory(prefix="lurker-raid1c-browser-", dir=scratch_root()) as directory:
            binary = Path(directory).resolve() / "executable"
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o700)
            args = ["--binary", str(binary), "--commit", "a" * 40, "--firefox", str(binary)]
            with mock.patch.object(SUITE.platform, "system", return_value="OpenBSD"), \
                 mock.patch.object(SUITE.os, "geteuid", return_value=0), \
                 mock.patch.object(SUITE, "private_binary"):
                with self.assertRaises(SystemExit):
                    SUITE.parse_args(args)
                options = SUITE.parse_args([*args, "--owner-user", "fixture"])
                self.assertEqual(options.firefox, binary)
                self.assertIsNone(options.mount_root)
                self.assertFalse(options.native_folder_authorization)

    def test_retained_header_capture_is_bounded_and_preserves_conflicting_roles(self):
        with tempfile.TemporaryDirectory(prefix="lurker-raid1c-header-", dir=scratch_root()) as directory:
            path = Path(directory) / "member.img"
            value = bytearray(8192 + 168)
            struct.pack_into("=Q", value, 8192, 0x4d4152436372616d)
            for offset, number in [(8, 6), (32, 2), (36, 0), (52, 0x1c)]:
                struct.pack_into("=I", value, 8192 + offset, number)
            struct.pack_into("=Q", value, 8192 + 152, 12)
            path.write_bytes(value)
            before = path.read_bytes()
            header = SUITE.native_headers([path])[path.name]
            self.assertEqual(header["member_index"], 0)
            self.assertEqual(header["generation"], 12)
            self.assertEqual(path.read_bytes(), before)
            path.write_bytes(b"truncated")
            with self.assertRaises(AssertionError): SUITE.native_headers([path])

    def test_long_encrypted_parent_does_not_lengthen_native_mountpoint(self):
        root = Path("/srv/build/lurker/protected/lab/lurker-conformance-abcdefgh")
        parent = SUITE.member_parent(root, True)
        self.assertEqual(len(parent.name), 120)
        self.assertTrue(parent.is_relative_to(root))
        self.assertGreater(len(str(parent / "primary.img")), 90)
        self.assertLess(len(str(root / "mount with spaces")), 90)
        self.assertEqual(SUITE.member_parent(root, False), root)

    def test_argument_validation_blocks_storage_runs_on_development_host(self):
        with mock.patch.object(SUITE.platform, "system", return_value="Linux"), \
             mock.patch.object(SUITE.os, "geteuid", return_value=0), \
             self.assertRaises(SystemExit) as error:
            SUITE.parse_args(["--binary", "/unrelated/lurker", "--commit", "0" * 40])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
