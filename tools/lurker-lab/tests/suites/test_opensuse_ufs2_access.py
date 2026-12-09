import errno
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.opensuse_ufs2_access import ACTIONS, unrelated_access_denied, unrelated_account


class OpenSuseUfs2AccessTests(unittest.TestCase):
    def setUp(self):
        self.mount = {"mountpoint": "/var/db/lurker-lab/storage-fixtures/test/mnt", "namespace": "mnt:[1]"}
        self.account = SimpleNamespace(pw_name="nobody", pw_uid=65534, pw_gid=65533)
        self.receipt = {
            "parent": "/var/db/lurker-lab/storage-fixtures/test", "namespace": "mnt:[1]",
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
                "lurker_lab.suites.opensuse_ufs2_access.pwd.getpwnam", return_value=account,
            ), patch("lurker_lab.suites.opensuse_ufs2_access.os.getuid", return_value=1401), patch(
                "lurker_lab.suites.opensuse_ufs2_access.os.getgid", return_value=1401,
            ), patch("lurker_lab.suites.opensuse_ufs2_access.os.getgroups", return_value=[1401, 1402]):
                with self.assertRaisesRegex(ValueError, "distinct UID and GID"):
                    unrelated_account()
