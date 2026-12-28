"""Use an isolated SQLite writer and simulated process identities."""

import os
from pathlib import Path
import signal
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import read_json
from lurker_lab.suites.linux import linux_directory_worker as worker
from lurker_lab.suites.resources import commands_closed


class LinuxWorkerTests(unittest.TestCase):
    binding = {'worker': {'pid': 900, 'birth': '101'}, 'monitor': {'pid': 800}}

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.case = SimpleNamespace(work=self.work, add_evidence=Mock(), retained=[])
        self.fixture = SimpleNamespace(case=self.case, point=self.work, environment={'PATH': '/usr/bin:/bin'},
                                       inputs=SimpleNamespace(tools={'python': sys.executable}), identity=SimpleNamespace(uid=1001),
                                       script=self.work / 'writer.py', observe_mount=lambda: 'original',
                                       session_binding=lambda: self.binding)

    def test_only_the_original_process_and_mount_can_authorize_interruption(self):
        initial = dict(start_ticks=101, ppid=800)
        with (patch.object(worker, 'linux_proc_bytes', return_value=b''),
              patch.object(worker, 'decode_linux_process_status', return_value={'uids': [1001] * 4}),
              patch.object(worker, 'linux_process_stat', return_value=initial) as stat,
              patch('os.geteuid', return_value=1001), patch('os.close') as close,
              patch('os.pidfd_open', return_value=123, create=True) as opened,
              patch('signal.pidfd_send_signal', create=True) as send, patch('select.select', return_value=([123], [], []))):
            for current in (dict(initial, start_ticks=102), dict(initial, ppid=801)):
                stat.return_value = current
                with self.assertRaises(ValueError):
                    worker.interrupt_backend(self.binding, 1001, lambda: True)
            opened.assert_not_called()
            stat.return_value = initial
            with self.assertRaises(ValueError):
                worker.interrupt_backend(self.binding, 1001, Mock(side_effect=[True, False]))
            send.assert_not_called()
            close.assert_called_once_with(123)
            self.assertEqual(worker.interrupt_backend(self.binding, 1001, lambda: True), signal.SIGKILL)
            send.assert_called_once_with(123, signal.SIGKILL)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process observation')
    def test_committed_writer_remains_live_until_the_verified_interruption(self):
        payload = bytes(range(256)) * 32
        (self.work / 'durable data').write_bytes(payload)
        source = Path(__file__).resolve().parents[2] / 'src/lurker_lab/suites/native/sqlite_writer.py'
        self.fixture.script.write_text("import runpy,sys,pathlib\n"
                                       f"runpy.run_path({str(source)!r})['sqlite_worker'](pathlib.Path(sys.argv[2]))\n")

        def observe(binding, uid, owned):
            self.assertTrue(owned())
            self.assertFalse(commands_closed(self.work))
            self.assertGreater((self.work / 'profile.sqlite-wal').stat().st_size, 0)
            return 9

        with patch.object(worker, 'interrupt_backend', side_effect=observe):
            self.assertEqual(worker.interrupt_with_writer(self.fixture, self.binding, 'original'), 9)
        self.assertTrue(commands_closed(self.work))
        self.assertEqual(read_json(self.work / 'fault-sqlite/result.json')['exit'], 0)
        connection = sqlite3.connect(self.work / 'profile.sqlite')
        try:
            self.assertEqual(connection.execute('SELECT value FROM committed WHERE id=1').fetchone(), (payload,))
        finally:
            connection.close()

    def test_replaced_mount_or_session_cannot_start_the_writer(self):
        with patch.object(worker.subprocess, 'Popen') as start:
            for binding, mount in ((self.binding, 'another'), ({}, 'original')):
                with self.assertRaisesRegex(ValueError, 'changed before the SQLite write'):
                    worker.interrupt_with_writer(self.fixture, binding, mount)
        start.assert_not_called()
        self.assertFalse((self.work / 'fault-sqlite').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process observation')
    def test_unconfirmed_writer_cannot_trigger_the_fault(self):
        self.fixture.script.write_text("import sys\nprint('{}', flush=True)\nsys.stdin.read()\n")
        with patch.object(worker, 'interrupt_backend') as interrupt, self.assertRaises(ValueError):
            worker.interrupt_with_writer(self.fixture, self.binding, 'original')
        interrupt.assert_not_called()
        self.assertTrue(commands_closed(self.work))
