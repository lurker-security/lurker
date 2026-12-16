from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.environment.package_checkpoint import prepare


class RestartFixture(Exception):
    pass


class PackageCheckpointTests(unittest.TestCase):
    def test_real_exec_keeps_the_worker_pid_and_runs_the_package_operation_once(self):
        code = '''
import json,os,sys
from pathlib import Path
from lurker_lab.common.records import atomic_json,sha256_file
import lurker_lab.environment.package_checkpoint as checkpoint
root=Path(sys.argv[1]);profile={'sha256':'profile','manager':'apt'}
request={'action':'apply','python':sys.executable,'tools_path':__file__,'tools_sha256':sha256_file(__file__)}
def install(profile,sudo,journal,apply):
 with (root/'calls').open('a') as stream:stream.write(str(os.getpid())+'\\n')
 lock={'manager':'apt','packages':{'python3':'selected'}}
 atomic_json(root/'dependency-lock.json',lock)
 return lock,[{'id':'native-packages','status':'ready'}],['python3']
checkpoint.observe=lambda lock,sudo:None
lock,changes,missing=checkpoint.prepare(request,profile,'/unused/sudo',root,package_prepare=install)
print(json.dumps({'pid':os.getpid(),'changes':changes,'missing':missing}))
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            program = root / "worker fixture.py"
            program.write_text(code)
            package = Path(__file__).resolve().parents[2] / "lurker-lab/src"
            process = subprocess.Popen([sys.executable, str(program), str(root)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env=os.environ | {"PYTHONPATH": str(package)})
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(process.returncode, 0, stderr.decode())
            self.assertEqual(json.loads(stdout)["pid"], process.pid)
            self.assertEqual((root / "calls").read_text().splitlines(), [str(process.pid)])
            self.assertEqual(json.loads(stdout)["missing"], ["python3"])

    def test_restart_resumes_the_completed_transaction_and_preserves_its_changes(self):
        profile = {"sha256": "profile", "manager": "dnf"}
        request = {"action": "apply", "operation": "original"}
        lock = {"manager": "dnf", "packages": {"python3": "3.15"}}
        changes = [{"id": "native-packages", "status": "ready"}]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            atomic_json(root / "dependency-lock.json", lock)
            install = Mock(return_value=(lock, changes, ["python3-devel"]))
            restart = Mock(side_effect=RestartFixture)
            with self.assertRaises(RestartFixture):
                prepare(request, profile, "/usr/bin/sudo", root, package_prepare=install, restart_worker=restart)
            self.assertEqual(read_json(root / "packages-completed.json")["changes"], changes)
            with patch("lurker_lab.environment.package_checkpoint.observe") as observe:
                result = prepare(request, profile, "/usr/bin/sudo", root, package_prepare=install)
            self.assertEqual(result, (lock, changes, ["python3-devel"]))
            self.assertEqual(install.call_count, 1)
            restart.assert_called_once_with(request)
            observe.assert_called_once_with(lock, "/usr/bin/sudo")
            self.assertTrue((root / "package-stage-resume.json").is_file())
            with self.assertRaisesRegex(ValueError, "frozen worker inputs"):
                prepare(request | {"operation": "different"}, profile, "/usr/bin/sudo", root, package_prepare=install)

    def test_changed_completed_package_versions_block_continuation(self):
        from lurker_lab.environment.package_checkpoint import observe
        adapter = SimpleNamespace(manager="dnf", installed=lambda name: "3.16")
        with patch("lurker_lab.environment.packages.package_adapter", return_value=adapter):
            with self.assertRaisesRegex(ValueError, "versions changed"):
                observe({"manager": "dnf", "packages": {"python3": "3.15"}}, "/usr/bin/sudo")

    def test_completed_openbsd_branch_is_checked_without_removing_other_native_libraries(self):
        from lurker_lab.environment.package_checkpoint import observe
        with patch('lurker_lab.environment.bsd_packages.query', return_value='openssl-3.5.10v0\nopenssl-4.0.3v0\n'):
            observe({'manager': 'pkg_add', 'packages': {'openssl': '4.0.3v0'}}, '/usr/local/bin/sudo')
            with self.assertRaises(ValueError):
                observe({'manager': 'pkg_add', 'packages': {'openssl': '4.1.0v0'}}, '/usr/local/bin/sudo')

    def test_verification_and_unchanged_setup_do_not_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            restart = Mock()
            for action in ("apply", "verify"):
                prepare({"action": action}, {"sha256": "profile"}, "/usr/bin/sudo", temporary,
                        package_prepare=Mock(return_value=({}, [], [])), restart_worker=restart)
            restart.assert_not_called()


if __name__ == "__main__":
    unittest.main()
