import copy
import unittest

from lurker_lab.environment.netbsd_library_transaction import BACKUPS, NAMES, rollback_selection, validate


class NetBSDLibraryTransactionTests(unittest.TestCase):
    def fixture(self):
        return {"schema": 1, "role": "netbsd-fuse", "libraries": {
            name: {"target": "/usr/lib/" + name + ".0", "alias": "/usr/lib/" + name,
                   "before_sha256": "a" * 64, "after_sha256": "b" * 64, "backup": BACKUPS + "/" + "a" * 64,
                   "mode": 0o444, "uid": 0, "gid": 0} for name in NAMES}}

    def test_interrupted_replacement_restores_only_confirmed_new_bytes(self):
        record = self.fixture()
        observed = {name: "a" * 64 for name in NAMES}
        self.assertEqual(rollback_selection(record, observed), [])
        observed[NAMES[0]] = "b" * 64
        self.assertEqual(rollback_selection(record, observed), [NAMES[0]])
        observed[NAMES[1]] = "foreign"
        with self.assertRaisesRegex(ValueError, "outside its retained transaction"):
            rollback_selection(record, observed)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            rollback_selection(record, {})

    def test_unknown_paths_permissions_and_library_sets_cannot_authorize_recovery(self):
        original = self.fixture()
        for key, value in (("target", "/usr/lib/../lib/libpuffs.so.2.0"), ("target", "/usr/lib/libforeign.so.2.0"),
                           ("alias", "/tmp/libpuffs.so.2"), ("backup", "/etc/passwd"), ("before_sha256", "bad"),
                           ("mode", 0o644), ("mode", 0), ("mode", 0o4444), ("uid", 1401), ("uid", False), ("gid", -1)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                record = copy.deepcopy(original)
                record["libraries"][NAMES[0]][key] = value
                validate(record)
        original["libraries"].pop(NAMES[-1])
        with self.assertRaises(ValueError):
            validate(original)


if __name__ == "__main__":
    unittest.main()
