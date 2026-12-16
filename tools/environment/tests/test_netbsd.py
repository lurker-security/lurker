import json
from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.netbsd import EXPECTED, MIN_SOCKBUF, prepare, snapshot


class NetBSDSettingsTests(unittest.TestCase):
    def test_libperfuse_requires_sufficient_socket_limits_now_and_at_boot(self):
        identity = SimpleNamespace(sudo="/usr/pkg/bin/sudo", uid=123)
        for live, boot in ((262144, MIN_SOCKBUF), (MIN_SOCKBUF, 0), (MIN_SOCKBUF, 2 * MIN_SOCKBUF)):
            state = {"sbmax": live, "sbmax_at_boot": boot}
            with self.subTest(**state), patch("lurker_lab.environment.netbsd.command") as command:
                command.return_value.stdout = json.dumps(state)
                self.assertEqual(snapshot(identity), {"sbmax_ready": live >= MIN_SOCKBUF,
                                                      "sbmax_at_boot_ready": boot >= MIN_SOCKBUF})
                self.assertEqual(command.call_args.args[0][-3:], ["inspect", "123", "4194304"])

    def test_repeat_and_read_only_verification(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=EXPECTED) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=True), ([], EXPECTED))
            snapshot.assert_called_once_with(unittest.mock.ANY)
        original = dict(EXPECTED, usermount="0", member=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=original) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=False), ([], original))
            self.assertEqual(snapshot.call_count, 1)


if __name__ == "__main__":
    unittest.main()
