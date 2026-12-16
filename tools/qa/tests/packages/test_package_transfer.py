from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.common.packages import freeze_packages
from lurker_lab.suites.packages.package_transfer import receive_package, stage_local_package, transfer_package


class Local:
    def python(self, interpreter, code, args, *, data, timeout):
        return subprocess.run([interpreter, "-c", code, *args], input=data, capture_output=True,
                              check=True, timeout=timeout)


class PackageTransferTests(unittest.TestCase):
    def test_local_worker_consumes_only_its_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "source/debian").mkdir(parents=True)
            (root / "source/debian/test.deb").write_bytes(b"test")
            record = freeze_packages(root / "source", root / "packages")["debian"]
            for _ in range(2):
                stage_local_package(root / "packages", root, record)
            receive_package(root, root / "job", record)
            (root / "job/packages" / record["path"]).write_bytes(b"changed")
            self.assertEqual((root / "packages" / record["path"]).read_bytes(), b"test")

    def test_target_isolation_and_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for host in ("debian", "ubuntu"):
                folder = root / "source" / host
                folder.mkdir(parents=True)
                (folder / "example.deb").write_bytes(host.encode())
            records = freeze_packages(root / "source", root / "packages")
            work = root / "work"
            job = work / "job"
            for host in ("debian", "fedora"):
                transfer_package(Local(), sys.executable, root / "packages", work, records[host])
            self.assertEqual([path.read_bytes() for path in work.iterdir()], [b"debian"])
            record = records["debian"]
            receive_package(work, job, record)
            receive_package(work, job, record, resume=True)
            (job / "packages" / record["path"]).write_bytes(b"edited")
            with self.assertRaisesRegex(ValueError, "frozen bytes"):
                receive_package(work, job, record, resume=True)
