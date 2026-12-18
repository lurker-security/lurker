import hashlib
import unittest
from unittest.mock import Mock

from lurker_lab.suites.packages.gentoo_recovery import PROBE, case_path, failed_preparation


class PreparationRecovery(unittest.TestCase):
    def test_only_verified_early_failure_qualifies(self):
        compile(PROBE, "gentoo-preparation-probe", "exec")
        key = "gentoo/B05/none/none/none/none/mixed/none/none/none/default"
        plan = {"plan": [dict(id="B05", host="gentoo", key=key)]}
        sha = "1" * 64
        transaction = hashlib.sha256((sha + "/" + key).encode()).hexdigest()[:32]
        prefix = "evidence/" + case_path(key).split("/")[-1].removesuffix(".json") + "-"
        command = dict(exit=1, status="completed", retained=False, process={"pid": 1234},
                       argv=["/usr/bin/sudo", "-n", "/usr/bin/python3.14"])
        data = {
            "initial-installation": dict(query="", query_exit=0, audit="", audit_exit=0, conflicts=[]),
            "package-prepare-command": command,
            "initial-package-query-command": {}, "initial-package-audit-command": {},
            "package-prepare-observation": dict(schema=1, uncertain=True,
                error="[Errno 2] No such file or directory: '/etc/machine-id'"),
            "retained-resources": {"resources": [
                dict(kind="native-package-state", action="prepare", transaction=transaction, reason="protocol")]}}
        bundle = Mock(files={prefix + name + ".json" for name in data})
        bundle.json.side_effect = lambda path: data[path[len(prefix):-5]]
        self.assertEqual(failed_preparation(bundle, plan, sha)[1:3], (transaction, 1234))
        for change in (dict(status="running"), dict(retained=True), dict(exit=0)):
            data["package-prepare-command"] = command | change
            with self.assertRaises(ValueError):
                failed_preparation(bundle, plan, sha)
        data["package-prepare-command"] = command
        bundle.files.add(prefix + "package-install-command.json")
        with self.assertRaises(ValueError):
            failed_preparation(bundle, plan, sha)
