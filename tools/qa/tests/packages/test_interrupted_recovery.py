"""A boot change alone does not identify the installation or the interrupted case."""

from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

from lurker_lab.suites.classification import case_path
from lurker_lab.suites.packages import interrupted_recovery as recovery


class InterruptedInstallTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.key = "debian/V01/luks1/fat32/inner/file/login-user/cli/passphrase/aes/default"
        first = "debian/B05/none/none/none/none/mixed/none/none/none/default"
        sha, stamp = "1" * 64, "2" * 64
        self.transaction = sha256((stamp + "/" + first).encode()).hexdigest()[:32]
        self.prefix = Path(case_path(self.key)).stem
        self.mode = {"mode": "install-supplied-package", "sha256": sha}
        observations = {
            "package-inventory": {"sha256": sha},
            "installation-mode": self.mode,
            "package-install-observation": dict(transaction=self.transaction, action="install", exit=0,
                                                initial_restored=False, files=dict(bytes_match=True, admin_owned=True)),
            "package-install-command": {"argv": ["/usr/bin/sudo", "-n", "/usr/bin/python3"]},
        }
        records = {"evidence/" + Path(case_path(first)).stem + "-" + k + ".json": v for k, v in observations.items()}
        records[case_path(first)] = dict(status="PASS", plan_sha256=stamp, artifact_sha256=sha, evidence=list(records))
        self.retained = [self.prefix, "package-" + self.transaction]
        records["host.json"] = dict(retained=self.retained)
        self.interruption = {"key": self.key}
        records["evidence/interruption.json"] = {"current": self.interruption}
        records[f"evidence/{self.prefix}-cleanup-closed.json"] = {"valid": True}
        self.target = SimpleNamespace(
            identity=SimpleNamespace(host_id="debian", system="Linux", sudo="/usr/bin/sudo"), sha=stamp,
            job=self.root, restore=Mock(return_value=nullcontext(True)), result={"released": True},
            plan={"plan": [dict(key=first, host="debian", id="B05")]}, bundle=SimpleNamespace(json=records.__getitem__))

    def test_existing_installation_and_extra_resources_never_reach_restoration(self):
        self.assertIsNone(recovery.verify_case(self.target, self.transaction))
        self.assertEqual(recovery.installation(self.target)[0], self.transaction)
        self.mode["mode"] = "verified-in-place"
        with self.assertRaises(ValueError):
            recovery.installation(self.target)
        self.retained.append("other")
        with self.assertRaises(ValueError):
            recovery.verify_case(self.target, self.transaction)

    def test_mapper_check_follows_the_installation_probe_only_on_dragonfly(self):
        self.target.identity.boot, self.target.identity.release = "new", "os"
        self.target.output, self.target.owner = self.root, {}
        self.target.transport = Mock()
        with (patch.object(recovery, "RetainedHost", return_value=self.target),
              patch.object(recovery, "installation", return_value=("transaction", {}, "python")),
              patch.object(recovery, "verify_case", return_value="fixture"),
              patch.object(recovery, "run") as run,
              patch.object(recovery, "after_boot_action") as action):
            action.side_effect = ValueError("probe")
            run.return_value = True
            with self.assertRaisesRegex(ValueError, "probe"):
                recovery.recover_interrupted(self.root, None, "dragonflybsd")
            action.side_effect = None
            run.side_effect = [True, {"transaction": "fixture", "retired": True}] * 2
            recovery.recover_interrupted(self.root, None, "openbsd")
            self.target.transport.run.assert_not_called()
            recovery.recover_interrupted(self.root, None, "dragonflybsd")
            self.target.transport.run.assert_called_once_with(
                ["/usr/bin/sudo", "-n", "--", "/bin/sh", "-c", recovery.LOAD_DRAGONFLY_MAPPER,
                 "lurker-lab-dragonfly-mapper"])

    def test_refuse_a_changed_key_or_a_job_with_a_mount(self):
        self.interruption["key"] = self.key.replace("debian", "gentoo")
        with self.assertRaises(ValueError):
            recovery.verify_case(self.target, self.transaction)
        self.interruption["key"] = self.key
        with (patch.object(recovery, "RetainedHost", return_value=self.target),
              patch.object(recovery, "run", return_value=False) as check,
              patch.object(recovery, "after_boot_action") as action):
            with self.assertRaisesRegex(ValueError, "mount"):
                recovery.recover_interrupted(self.root, None, "debian")
            action.assert_not_called()
            check.return_value = True
            self.assertEqual(recovery.recover_interrupted(self.root, None, "debian"), {"released": True})
            self.assertEqual([call.args[-1] for call in action.call_args_list], ["probe", "restore"])
