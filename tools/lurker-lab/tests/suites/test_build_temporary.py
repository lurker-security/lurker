import os
from pathlib import Path
import shutil
import socket
import tempfile
import unittest

from lurker_lab.suites.build_temporary import prepare_temporary


class NativeTemporaryTests(unittest.TestCase):
    def allocate(self):
        result = prepare_temporary()
        self.addCleanup(shutil.rmtree, result["path"])
        return result

    def test_each_worker_gets_a_short_private_directory_on_native_storage(self):
        first, second = self.allocate(), self.allocate()
        self.assertNotEqual(first["path"], second["path"])
        self.assertLessEqual(len(os.fsencode(first["path"])), 24)
        info = Path(first["path"]).lstat()
        self.assertEqual((info.st_uid, info.st_mode & 0o777), (os.getuid(), 0o700))
        self.assertEqual((first["device"], first["inode"]), (info.st_dev, info.st_ino))

    def test_a_long_round_path_does_not_overflow_a_source_test_unix_socket(self):
        parent = tempfile.TemporaryDirectory(prefix="native-round-")
        self.addCleanup(parent.cleanup)
        job = Path(parent.name) / "qualification" / ("pilot-" + "a" * 64) / "temporary"
        job.mkdir(parents=True)
        self.assertGreater(len(os.fsencode(job / "control.sock")), 104)
        result = self.allocate()
        fixture = Path(result["path"]) / ("source-test-" + "a" * 32)
        fixture.mkdir(mode=0o700)
        endpoint = fixture / "control.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(endpoint))
            server.listen(1)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(endpoint))
                connected, _ = server.accept()
                with connected:
                    client.sendall(b"native socket works")
                    self.assertEqual(connected.recv(64), b"native socket works")
