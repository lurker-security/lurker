from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.linux.linux_audit_recovery import audit_closed
from lurker_lab.suites.linux.linux_install import rpm_audit


class AuditRecoveryTests(unittest.TestCase):
    def test_only_a_finished_read_only_check_with_an_unchanged_host_is_released(self):
        work = Path(self.enterContext(TemporaryDirectory())).resolve()
        check = work / "initial-package-audit"
        command = dict(argv=rpm_audit(), process=dict(pid=78), status="timeout", retained=True)
        atomic_json(check / "result.json", command)
        atomic_json(check / "process.json", command["process"])
        package = work / "installed"
        request = dict(work=str(work), command=command, paths=[str(package)])
        with patch("os.kill") as query:
            self.assertFalse(audit_closed(request))
            query.assert_called_once_with(78, 0)
            query.side_effect = ProcessLookupError()
            self.assertTrue(audit_closed(request))
            for path in (package, work / "package-prepare", work / "package-install"):
                path.mkdir()
                self.assertFalse(audit_closed(request))
                path.rmdir()
            atomic_json(check / "process.json", dict(pid=79))
            self.assertFalse(audit_closed(request))
