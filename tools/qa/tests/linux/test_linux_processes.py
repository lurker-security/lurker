from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from lurker_lab.suites.linux.linux_processes import active_references


def stat_row(pid, start=100):
    return str(pid) + ' (inert process) S ' + ' '.join(['0'] * 18 + [str(start)]) + '\n'


class LinuxReferenceParsers(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def process(self, pid, *, exe='/usr/bin/inert', mapping='', descriptor=None):
        root = self.root/str(pid)
        root.mkdir()
        (root/'stat').write_text(stat_row(pid))
        (root/'exe').symlink_to(exe)
        (root/'maps').write_text(mapping)
        (root/'fd').mkdir()
        if descriptor is not None:
            (root/'fd/3').symlink_to(descriptor)
        return root

    def test_executable_maps_and_open_descriptors_all_retain_their_owners(self):
        name = '/usr/lib/lurker/runtime/payload'
        self.process(11, exe='/usr/lib/lurker/bin/lurker')
        self.process(12, mapping='7fff0000-7fff1000 r--p 00000000 00:01 42 ' + name + ' (deleted)\n')
        self.process(13, descriptor=name)
        self.process(14)
        observed = active_references([name], str(self.root))
        self.assertEqual(observed['processes'], [11, 12, 13])
        self.assertEqual(observed['processes_observed'], 4)
        self.assertEqual(observed['file_probes'], 1)

    def test_kernel_thread_without_executable_still_has_its_descriptors_checked(self):
        path = self.process(1, descriptor='/usr/lib/lurker/payload')
        (path/'exe').unlink()
        self.assertEqual(active_references(['/usr/lib/lurker/payload'], str(self.root))['processes'], [1])

    def test_unreadable_or_malformed_inventory_cannot_claim_no_live_references(self):
        with self.assertRaises(ValueError):
            active_references(['/usr/lib/lurker/payload'], str(self.root))
        process = self.process(11, mapping='unrecognized kernel map\n')
        with self.assertRaises(ValueError):
            active_references(['/usr/lib/lurker/payload'], str(self.root))
        (process/'maps').write_text('')
        (process/'stat').write_text('11 malformed identity')
        with self.assertRaises(ValueError):
            active_references(['/usr/lib/lurker/payload'], str(self.root))


@unittest.skipUnless(sys.platform == 'linux', 'native Linux procfs is required')
class NativeLinuxReferenceControl(unittest.TestCase):
    def test_native_mapping_is_seen_then_disappears_after_natural_close(self):
        with tempfile.TemporaryDirectory() as directory:
            payload, ready, closed = Path(directory)/'payload', Path(directory)/'ready', Path(directory)/'closed'
            payload.write_bytes(b'inert native mmap reference control\n')
            code = "import mmap,pathlib,sys;f=open(sys.argv[1],'rb');m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ);f.close();pathlib.Path(sys.argv[2]).write_text('ready');sys.stdin.buffer.read(1);m.close();pathlib.Path(sys.argv[3]).write_text('closed');sys.stdin.buffer.read(1)"
            child = subprocess.Popen([sys.executable, '-I', '-B', '-c', code, str(payload), str(ready), str(closed)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                # Query the exact child under a private synthetic proc root.
                # Root-wide procfs observation is a separate native admin control.
                proc = Path(directory)/'proc'
                proc.mkdir()
                (proc/str(child.pid)).symlink_to('/proc/' + str(child.pid), target_is_directory=True)
                self.assertEqual(active_references([str(payload)], str(proc))['processes'], [child.pid])
                child.stdin.write(b'x')
                child.stdin.flush()
                deadline = time.monotonic() + 5
                while not closed.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(closed.exists())
                self.assertIsNone(child.poll())
                self.assertEqual(active_references([str(payload)], str(proc))['processes'], [])
            finally:
                child.communicate(b'xy', timeout=10)
            self.assertEqual(child.returncode, 0)
