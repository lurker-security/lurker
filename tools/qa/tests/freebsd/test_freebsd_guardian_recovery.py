"""No test here starts a CLI or changes a mount."""

import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.freebsd.freebsd_preferences_recovery import completion, release_backing

from lurker_lab.suites.freebsd.freebsd_guardian_recovery import recovery_program


class LateCreateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.result = dict(log=str(self.root / "observed.log"), guardian=dict(pid=2), process=dict(pid=3), ended="01")
        self.end = dict(schema=1, ended="02", process=self.result["process"], exit=0)
        self.request = dict(terminal=self.result)
        self.probe = self.enterContext(patch("os.kill", side_effect=ProcessLookupError))
        self.path = self.root / "eventual.json"
        atomic_json(self.path, self.end)

    def test_requires_the_same_successful_process_after_the_deadline(self):
        self.assertEqual(completion(self.request), self.end)
        for change in (dict(ended="00"), dict(process=dict(pid=4)), dict(exit=1)):
            atomic_json(self.path, self.end | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                completion(self.request)

    def test_a_live_pid_blocks_release(self):
        self.probe.side_effect = None
        with self.assertRaisesRegex(ValueError, "still has a process"):
            completion(self.request)
        self.probe.assert_called_once_with(2, 0)

    def folder_inputs(self, backend):
        from hashlib import sha256
        from lurker_lab.suites.classification import case_path
        from lurker_lab.suites.freebsd.freebsd_preferences import freebsd_directory_lifecycle_recipe
        from lurker_lab.suites.freebsd.freebsd_preferences_recovery import preferences_inputs

        key = freebsd_directory_lifecycle_recipe(backend, "exfat")["key"]
        target = SimpleNamespace(job=Path("/job"), owner={"token": "token", "uid": 17})
        transaction = sha256(("token" + key).encode()).hexdigest()[:32]
        root = f"/srv/build/lurker/protected/lab/plain-exfat/{transaction}/backing/data"
        job = target.job / case_path(key).removesuffix(".json")
        names = ["installed-artifact-match", "pinned-inputs-match", "native-inventory-readable", "plain-exfat-backing",
                 "create-terminal-protocol", "create-exit", "ciphertext-directory-owned", "write-terminal-protocol", "write-exit"]
        steps = [dict(id=name, status="PASS") for name in names] + [dict(id="write-mount-identified", status="FAIL")]
        case = dict(key=key, status="FAIL", reason="assertion", steps=steps)
        terminal = dict(status="completed", exit=0, retained=False, protocol_valid=True, terminal_eof=True)
        cli = "/usr/local/bin/lurker"
        prepared = dict(transaction=transaction, status="ready", directory=dict(path=root, device=7))
        backing = dict(kind="freebsd-preferences-backing", reason="protocol", transaction=transaction)
        records = {
            "preferences-prepare-backing-observation": prepared, "preferences-storage-before": {},
            "preferences-prepare-backing-command": dict(argv=["sudo", "-n", "--", "/usr/local/bin/python3.15"]),
            "retained-resources": dict(resources=[backing]),
            "write-mount-error": dict(problem="[Errno 6] Device not configured"),
            "package-inventory": dict(files={"usr/local/bin/lurker": dict(sha256="original")}),
            "create-terminal": terminal | dict(log=str(job / "create/observed.log"), prompts=2,
                                               argv=[cli, "create", "--method", backend, root + "/vault"]),
            "write-terminal": terminal | dict(log=str(job / "write/observed.log"), prompts=1,
                                              argv=[cli, "mount", "--method", backend, root + "/vault", str(job / "payload/mount")]),
        }
        def inputs():
            return preferences_inputs(target, case, lambda _, label: records[label], "install")[2]

        return inputs, records, steps

    def test_managed_startup_failure_requires_the_original_mount_exit(self):
        inputs, records, steps = self.folder_inputs("cryptomator")
        records["preferences-cleanup-error"] = dict(problem="FreeBSD session differs from the native folder mount")
        steps[-2:] = [dict(id="write-exit", status="FAIL")]
        records["write-terminal"]["exit"] = 1
        self.assertEqual(inputs()["close"]["backend"], "cryptomator")
        for row, change in ((records["preferences-cleanup-error"], dict(problem="other")),
                            (records["write-terminal"], dict(exit=0)), (steps[-1], dict(status="PASS"))):
            with patch.dict(row, change), self.assertRaises(ValueError):
                inputs()

    def test_directory_case_binds_the_original_filesystem_before_close(self):
        inputs, records, steps = self.folder_inputs("cryfs")
        prepared = records["preferences-prepare-backing-observation"]
        root = prepared["directory"]["path"]
        self.assertEqual(inputs()["filesystem"], "exfat")
        self.assertEqual(inputs()["close"]["device"], 7)
        for row, change in ((prepared["directory"], dict(path=root.replace("exfat", "ufs2"))),
                            (records["write-terminal"], dict(exit=1)), (steps[1], dict(status="FAIL"))):
            with patch.dict(row, change), self.assertRaises(ValueError):
                inputs()

    def test_backing_must_match_before_retirement(self):
        target = SimpleNamespace(owner={}, output=self.root)
        claim = self.request | dict(prepared={"original": True}, transaction="original")
        proof = dict(transaction="original", status="retired", release=dict(kernel_mds=0, process_references=0))
        with patch("lurker_lab.suites.freebsd.freebsd_preferences_recovery.run") as run:
            run.side_effect = [self.end, {}]
            with self.assertRaisesRegex(ValueError, "backing changed"):
                release_backing(target, "python", claim)
            self.assertEqual(run.call_count, 2)
            run.side_effect = [self.end, claim["prepared"], proof, self.end, proof]
            release_backing(target, "python", claim)
            release_backing(target, "python", claim)
        self.assertEqual(json.loads((self.root / "retired-backing.json").read_bytes()), proof)


@unittest.skipIf(os.getuid() == 0, "The recovery check requires a login account.")
class FailedFolderChecks(unittest.TestCase):
    def setUp(self):
        from lurker_lab.suites.freebsd.freebsd_folder_close import close_program

        scope = {}
        exec(close_program().split("print(json.dumps(close_failed_mount(")[0], scope)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source, point = root / "vault", root / "mount"
        source.mkdir()
        point.mkdir()
        owner = source.stat()
        self.request = dict(backend="cryfs", uid=owner.st_uid, source=str(source), point=str(point),
                            device=owner.st_dev, sha256="verified")
        self.identity = f"cryfs@{source} on {point} (fusefs.cryfs, nosuid, mounted by qa)"
        self.session = dict(source=str(source), mountpoint=str(point), backend="cryfs", readonly=False,
                            source_identity=dict(device=owner.st_dev, inode=owner.st_ino),
                            process=dict(pid=2), supervisor=dict(pid=3), mount_identity=self.identity)
        cli = Mock()
        cli.resolve.return_value = cli
        cli.stat.return_value = SimpleNamespace(st_uid=0, st_mode=0o100755)
        cli.__str__ = Mock(return_value="/usr/local/bin/lurker")
        self.sessions = Mock(side_effect=[[self.session], []])
        self.commands = Mock()
        self.commands.check_output.side_effect = [self.identity, ""]
        self.probe = Mock(side_effect=ProcessLookupError)
        self.group = Mock(side_effect=ProcessLookupError)
        scope.update(Path=lambda p: cli if p == "/usr/local/bin/lurker" else Path(p),
                     os=SimpleNamespace(getuid=os.getuid, kill=self.probe, killpg=self.group), sha256_file=lambda p: "verified",
                     case_sessions=self.sessions, subprocess=self.commands)
        self.close = scope["close_failed_mount"]

    def set_profile(self):
        import pwd

        user = pwd.getpwuid(os.getuid()).pw_name
        source = self.request["source"]
        point = Path(self.request["point"]).parent / "payload/mount"
        point.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.request.update(point=str(point), profile=[2, 3])
        self.sessions.side_effect = [[], []]
        self.identity = f"cryfs@{source} on {point} (fusefs.cryfs, nosuid, read-only, mounted by {user})"
        self.commands.check_output.side_effect = [self.identity, ""]

    def test_read_only_profile_has_no_cli_session_and_uses_normal_close(self):
        self.set_profile()
        self.assertTrue(self.close(self.request)["closed"])
        self.assertEqual(self.commands.run.call_args.args[0], ["/sbin/umount", self.request["point"]])
        self.assertEqual(self.probe.call_count, 2)
        self.group.assert_called_once_with(self.request["profile"][1], 0)

    def test_live_profile_group_prevents_unmount_after_wrapper_exit(self):
        self.set_profile()
        self.group.side_effect = None
        with self.assertRaisesRegex(ValueError, "group is still active"):
            self.close(self.request)
        self.commands.run.assert_not_called()

    def test_profile_cannot_close_a_changed_mount_or_live_process(self):
        for change in ("session", "writable", "live"):
            self.set_profile()
            if change == "session":
                self.sessions.side_effect = [[self.session]]
            elif change == "writable":
                self.commands.check_output.side_effect = [self.identity.replace("read-only, ", "")]
            else:
                self.probe.side_effect = None
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.close(self.request)
        self.commands.run.assert_not_called()

    def set_managed(self):
        import pwd

        self.request["backend"] = "cryptomator"
        point = Path(self.request["point"])
        info = point.stat()
        self.session.update(backend="cryptomator", schema=2, managed=dict(protocol=1), mount_identity=None,
                            mounted_directory=None, managed_underlay=dict(device=info.st_dev, inode=info.st_ino))
        user = pwd.getpwuid(os.getuid()).pw_name
        row = "lurker-cryptomator-" + "a" * 32 + f" on {point} (fusefs, nosuid, mounted by {user})"
        self.commands.check_output.side_effect = [row, ""]

    def test_managed_close_uses_the_installed_cli_without_signals(self):
        self.set_managed()
        self.assertTrue(self.close(self.request)["closed"])
        self.assertEqual(self.commands.run.call_args.args[0],
                         ["/usr/local/bin/lurker", "unmount", "--method", "cryptomator", self.request["source"]])
        self.probe.assert_not_called()

    def test_managed_close_rejects_a_changed_mount_or_lease(self):
        for change in (dict(managed=dict(protocol=2)), dict(mount_identity="other"), dict(process=None),
                       dict(managed_underlay=dict(device=-1, inode=1))):
            self.set_managed()
            self.sessions.side_effect = [[self.session]]
            with patch.dict(self.session, change), self.assertRaises(ValueError):
                self.close(self.request)
        self.set_managed()
        self.sessions.side_effect = [[self.session]]
        self.commands.check_output.side_effect = [self.identity]
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.commands.run.assert_not_called()

    def test_managed_close_checks_the_original_directory_after_exit(self):
        self.set_managed()
        self.session["managed_underlay"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "not restored"):
            self.close(self.request)
        self.commands.run.assert_called_once()

    def test_close_uses_only_the_original_source(self):
        self.assertTrue(self.close(self.request)["closed"])
        self.assertEqual(self.commands.run.call_args.args[0],
                         ["/usr/local/bin/lurker", "unmount", "--method", "cryfs", self.request["source"]])
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(self.sessions.call_count, 2)

    def test_replacement_session_stops_the_close(self):
        self.session["source"] += "-other"
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.commands.run.assert_not_called()

    def test_different_mount_stops_the_close(self):
        self.commands.check_output.side_effect = [self.identity + " other"]
        with self.assertRaises(ValueError):
            self.close(self.request)
        self.commands.run.assert_not_called()

    def test_live_supervisor_stops_the_close(self):
        self.probe.side_effect = [ProcessLookupError, None]
        with self.assertRaisesRegex(ValueError, "still in use"):
            self.close(self.request)
        self.commands.run.assert_not_called()

    def test_remaining_session_stops_retirement(self):
        self.sessions.side_effect = [[self.session], [self.session]]
        with self.assertRaisesRegex(ValueError, "remains"):
            self.close(self.request)


class RetiredFileTests(unittest.TestCase):
    def test_only_a_proven_zfs_file_release_can_restore_the_package(self):
        from lurker_lab.suites.classification import case_path
        from lurker_lab.suites.freebsd.freebsd_guardian_recovery import retired_zfs
        from lurker_lab.suites.freebsd.freebsd_state import GELI_ZFS_KEY, parse_geom

        target = SimpleNamespace(job=Path("/job"), owner={"token": "here"})
        steps = [dict(id=name, status="PASS") for name in (
            "close-verify-native-resources-released", "source-identity-stable", "installed-source-unchanged")]
        case = dict(key=GELI_ZFS_KEY, status="FAIL", cleanup="retained",
                    steps=steps + [dict(id="native-inventory-restored", status="FAIL")])
        state = dict(status="retired", sequence=10, next_phase=3, current_chain=None, pending_action=None,
                     release=dict(kernel_mds=0, native_fstat_probes=1, observed_md_units=0, process_references=0))
        claim = dict(scope="installed-freebsd-storage-fixture", filesystem="zfs", lock=target.owner, transaction="tx")
        probe = dict(transaction="install", action="probe", candidate_processes=[])
        native = "/usr/local/bin/python3.15"
        mesh = b'<mesh><class id="c"><name>MD</name><provider id="p"/></class></mesh>'
        empty = b'<class id="a"><name>ZFS::VDEV</name></class><class id="b"><name>ZFS::ZVOL</name></class>'
        operation = str(target.job / case_path(case["key"]).removesuffix(".json"))
        records = {
            "package-probe-observation": probe,
            "cleanup-storage-fixture-10-retire-command": dict(argv=["sudo", "-n", native], status="completed",
                                                               exit=0, retained=False),
            "storage-fixture-10-retire-observation": dict(claim=claim, state=state),
            "retained-resources": dict(resources=[dict(kind="installed-storage-fixture", reason="protocol",
                                                      operation=operation, transaction="tx")]),
            "storage-before": dict(valid=True, geom=parse_geom(mesh)),
            "storage-after": dict(valid=True, geom=parse_geom(mesh.replace(b"</mesh>", empty + b"</mesh>"))),
        }

        def inputs():
            return retired_zfs(target, case, lambda _, label: records[label], "tx", "install")

        self.assertEqual(inputs(), (native, "install",
                                    dict(retired=records["storage-fixture-10-retire-observation"], transaction="tx"),
                                    records["storage-after"]))
        for row, change in ((state, dict(status="open")), (state, dict(current_chain={"busy": True})),
                            (probe, dict(candidate_processes=[22])), (state["release"], dict(process_references=1)),
                            (claim, dict(lock={"token": "elsewhere"})), (steps[1], dict(status="FAIL")),
                            (records["storage-after"], dict(mounts=["/new"]))):
            with self.subTest(change=change), patch.dict(row, change), self.assertRaises(ValueError):
                inputs()


class GuardianRecoveryTests(unittest.TestCase):
    def setUp(self):
        program = recovery_program()
        self.assertLess(len(program.encode()), 128 * 1024)
        source = program.replace("packet=sys.stdin.buffer.read(16385)", "packet=b''").rsplit("\nprint(", 1)[0]
        self.scope = scope = {}
        original_umask = os.umask(0o077)
        try:
            exec(source, scope)
        finally:
            os.umask(original_umask)
        self.assertIn("close_volume", scope["observer"])
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.claim = dict(transaction="1" * 32, owner={"uid": self.root.stat().st_uid}, backend="geli",
                          filesystem="btrfs", cli_sha256="a" * 64, guardian_sha256="a" * 64)
        self.directory = self.root / self.claim["transaction"]
        self.directory.mkdir()
        self.source = self.directory / "scratch/work/lurker-fs-cli-aaaaaaaa/vault.img"
        self.source.parent.mkdir(parents=True)
        self.source.touch(mode=0o600)
        self.target = self.directory / "scratch/mount"
        self.target.mkdir()
        (self.directory / "claim.json").write_text(json.dumps(self.claim))
        self.close = Mock(return_value={"session": "original"})
        scope.update(FIXTURE_ROOT=str(self.root), root_path=lambda p, **kw: Path(p),
                     guard_owner=Mock(), GUARDIAN=str(self.source), guardian_file_request=Mock(),
                     hash_file=Mock(return_value=self.claim["cli_sha256"]),
                     guardian_refs_absent=Mock(return_value=True), save_record=Mock(),
                     observer={"close_volume": self.close})
        self.mounted = self.enterContext(patch("os.path.ismount", return_value=True))

    def recover(self, **fields):
        return self.scope["reconcile"](self.claim | dict(action="close") | fields)

    def test_only_the_original_file_can_close(self):
        self.assertEqual(self.recover(), {"session": "original"})
        self.close.assert_called_once_with(self.source, self.target, "geli", "btrfs", self.claim["owner"]["uid"])
        self.scope["save_record"].assert_called_once()

    def test_must_recheck_references_before_release(self):
        self.scope["guardian_refs_absent"].return_value = False
        with self.assertRaises(ValueError):
            self.recover()
        self.scope["save_record"].assert_not_called()

    def test_foreign_or_changed_files_have_no_authority(self):
        for change in (dict(cli_sha256="f" * 64), dict(backend="veracrypt"), dict(transaction="../other")):
            with self.assertRaises(ValueError):
                self.recover(**change)
        self.mounted.return_value = False
        with self.assertRaises(ValueError):
            self.recover()
        self.mounted.return_value = True
        self.source.chmod(0o644)
        with self.assertRaises(ValueError):
            self.recover()
        self.close.assert_not_called()
        self.scope["save_record"].assert_not_called()
