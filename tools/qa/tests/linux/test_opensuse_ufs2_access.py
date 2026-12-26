import errno
import json
import os
from pathlib import Path
import tempfile
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.linux.opensuse_ufs2_access import (
    ACTIONS, DROP_LOGIN_PRIVILEGES, UNRELATED_ACCESS, unrelated_access_denied, unrelated_account,
    unrelated_command, verify_reopened_access,
)
from lurker_lab.suites.storage.payload_spec import payload_expectations


class OpenSuseUfs2AccessTests(unittest.TestCase):
    def setUp(self):
        self.mount = {"mountpoint": "/srv/build/lurker/protected/lab/storage-fixtures/test/mnt", "namespace": "mnt:[1]"}
        self.account = SimpleNamespace(pw_name="nobody", pw_uid=65534, pw_gid=65533)
        self.receipt = {
            "parent": "/srv/build/lurker/protected/lab/storage-fixtures/test", "namespace": "mnt:[1]",
            "uid": 65534, "euid": 65534, "gid": 65533, "egid": 65533,
            "groups": [65533], "observations": dict.fromkeys(ACTIONS, errno.EACCES),
        }

    def test_accepts_distinct_credentials_and_actual_denials_after_parent_traversal(self):
        self.receipt["observations"]["open-page-read"] = errno.EPERM
        self.assertTrue(unrelated_access_denied(self.receipt, self.account, self.mount, 1401, 1401))

    def test_unexpected_mount_wrong_identity_and_missing_fixture_cannot_prove_denial(self):
        for field, value in (
            ("parent", "/var/db"), ("namespace", "mnt:[2]"), ("euid", 0),
            ("gid", 1401), ("groups", [1401, 65533]),
        ):
            with self.subTest(field=field):
                self.assertFalse(unrelated_access_denied(
                    self.receipt | {field: value}, self.account, self.mount, 1401, 1401,
                ))
        for result in (errno.ENOENT, 0):
            wrong = deepcopy(self.receipt)
            wrong["observations"]["open-page-write"] = result
            self.assertFalse(unrelated_access_denied(wrong, self.account, self.mount, 1401, 1401))

    def test_does_not_admit_a_privileged_or_overlapping_account(self):
        for uid, gid in ((0, 65533), (1401, 65533), (65534, 0), (65534, 1401), (65534, 1402)):
            account = SimpleNamespace(pw_name="nobody", pw_uid=uid, pw_gid=gid)
            with self.subTest(uid=uid, gid=gid), patch(
                "lurker_lab.suites.linux.opensuse_ufs2_access.pwd.getpwnam", return_value=account,
            ), patch("lurker_lab.suites.linux.opensuse_ufs2_access.os.getuid", return_value=1401), patch(
                "lurker_lab.suites.linux.opensuse_ufs2_access.os.getgid", return_value=1401,
            ), patch("lurker_lab.suites.linux.opensuse_ufs2_access.os.getgroups", return_value=[1401, 1402]):
                with self.assertRaisesRegex(ValueError, "distinct UID and GID"):
                    unrelated_account()

    def test_missing_setpriv_uses_protected_python_for_the_same_access_probe(self):
        path = '/usr/bin/python3.13'
        with (patch('lurker_lab.suites.linux.opensuse_ufs2_access.os.path.lexists', return_value=False),
              patch('lurker_lab.suites.linux.opensuse_ufs2_access.root_path', return_value=Path(path)) as protected):
            argv = unrelated_command('/usr/bin/sudo', path, self.account, self.mount['mountpoint'], 'payload')
        protected.assert_called_once_with(path, single=False)
        self.assertEqual(argv, ['/usr/bin/sudo', '-n', '--', path, '-I', '-S', '-B', '-c', DROP_LOGIN_PRIVILEGES,
                                '65534', '65533', '-I', '-S', '-B', '-c', UNRELATED_ACCESS, self.mount['mountpoint'], 'payload'])

    def test_original_reopen_checks_owner_bytes_and_drops_credentials_before_foreign_open(self):
        mount = self.mount | {"filesystem": "fuse.ufs", "root": {"uid": os.getuid(), "gid": os.getgid(), "mode": 0o40700}}
        guard = MagicMock(path=mount["mountpoint"])
        guard.__enter__.return_value = guard
        guard.check.return_value = mount
        payload = Mock()
        payload.check.return_value = mount["root"]
        original_page = mount["root"] | {"mode": 0o100600} | payload_expectations("verify")["page.txt"]
        payload.read.return_value = (b"test payload", original_page)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "foreign.json"
            log.write_text(json.dumps(self.receipt))
            operation = {
                "argv": [], "exit": 0, "duration_ms": 1, "log": str(log),
                "published_log": "logs/foreign.txt", "status": "completed",
            }
            case = Mock(work=root, retained=[], recipe={'operation': 'linux-ufs2-namespace'})
            case.operation.return_value = operation
            fixture = SimpleNamespace(
                identity=SimpleNamespace(host_id="debian", uid=os.getuid(), sudo="/usr/bin/sudo"),
                claim={"gid": os.getgid()}, state={"status": "open", "next_phase": 2, "current_chain": {"mount": mount}},
                mount_guard=lambda: guard, environment={}, python="/usr/bin/python3",
            )
            with (patch('lurker_lab.suites.linux.opensuse_ufs2_access.root_path', side_effect=lambda value, **_: Path(value)),
                  patch('lurker_lab.suites.linux.opensuse_ufs2_access.os.path.lexists', return_value=True),
                  patch('lurker_lab.suites.linux.opensuse_ufs2_access.os.access', return_value=True),
                  patch('lurker_lab.suites.linux.opensuse_ufs2_access.PayloadDirectory', return_value=payload)):
                verify_reopened_access(case, fixture, self.account)
                self.assertEqual([call.args for call in case.check.call_args_list], [
                    ("reopened-ufs2-owner-access", True),
                    ("reopened-ufs2-unrelated-access-denied", True),
                ])
                self.assertEqual(case.operation.call_args.args[1][:12], [
                    "/usr/bin/sudo", "-n", "--", "/usr/bin/setpriv", "--reuid", "65534",
                    "--regid", "65533", "--clear-groups", "--no-new-privs", "--", "/usr/bin/python3",
                ])

                for driver, mode, private in (('fuseblk', 0o700, True), ('fuseblk', 0o600, True),
                                              ('fuseblk', 0o710, False), ('ntfs3', 0o700, False)):
                    with self.subTest(driver=driver, mode=mode):
                        case.reset_mock()
                        mount["filesystem"] = driver
                        payload.read.return_value = (b"test payload", original_page | {"mode": 0o100000 | mode})
                        verify_reopened_access(case, fixture, self.account, filesystem="ntfs")
                        self.assertEqual([call.args for call in case.check.call_args_list], [
                            ("verify-ntfs-owner-access", private),
                            ("verify-ntfs-unrelated-access-denied", True),
                        ])
                mount["filesystem"] = "fuse.ufs"
                case.reset_mock()
                payload.read.return_value = (b"wrong", original_page | {"sha256": "f" * 64})
                case.check.side_effect = RuntimeError("owner mismatch")
                with self.assertRaisesRegex(RuntimeError, "owner mismatch"):
                    verify_reopened_access(case, fixture, self.account)
                self.assertEqual(case.check.call_args.args, ("reopened-ufs2-owner-access", False))
                case.operation.assert_not_called()

                case.reset_mock()
                payload.read.side_effect = FileNotFoundError("lost original page")
                with self.assertRaisesRegex(RuntimeError, "owner mismatch"):
                    verify_reopened_access(case, fixture, self.account)
                self.assertEqual(case.check.call_args.args, ("reopened-ufs2-owner-access", False))
                case.add_evidence.assert_called_once_with("reopened-owner-access", {"error": "lost original page"})
                case.operation.assert_not_called()
