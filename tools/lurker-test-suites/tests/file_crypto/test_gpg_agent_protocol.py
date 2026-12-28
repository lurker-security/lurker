from lurker_lab.common.scratch import scratch_root
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import tempfile
import sys
import threading
import time
import unittest

from lurker_lab.suites.file_crypto.gpg_agent_protocol import AgentConnection, socket_identity


class AgentProtocolTests(unittest.TestCase):
    @contextmanager
    def server(self, *, pid=None, reply=None, delay=0):
        with tempfile.TemporaryDirectory(prefix='ll-ap-', dir=scratch_root()) as root:
            path = Path(root) / 'S.agent'
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(path))
                path.chmod(0o600)
                listener.listen(1)
                listener.settimeout(1)
                commands, errors = [], []

                def serve():
                    try:
                        with listener.accept()[0] as connection:
                            connection.settimeout(1)
                            connection.sendall(b'OK native protocol fixture\n')
                            stream = connection.makefile('rb')
                            while command := stream.readline():
                                commands.append(command)
                                if command == b'GETINFO pid\n':
                                    time.sleep(delay)
                                    answer = reply if reply is not None else b'D ' + str(pid or os.getpid()).encode() + b'\nOK\n'
                                    connection.sendall(answer)
                                elif command == b'KILLAGENT\n':
                                    connection.sendall(b'OK closing connection\n')
                                    break
                                else:
                                    raise AssertionError('unexpected fixture command')
                    except (TimeoutError, BrokenPipeError, ConnectionResetError):
                        pass
                    except BaseException as error:
                        errors.append(error)

                thread = threading.Thread(target=serve)
                thread.start()
                try:
                    yield path, commands
                finally:
                    thread.join(timeout=3)
                    self.assertFalse(thread.is_alive())
                    self.assertFalse(errors)

    def test_shutdown_uses_the_same_peer_after_its_exact_pid_query(self):
        with self.server() as (path, commands):
            connection = AgentConnection(path, socket_identity(path), os.getpid())
            try:
                self.assertEqual(connection.verify(), os.getpid())
                self.assertTrue(connection.shutdown())
                with self.assertRaises(ValueError):
                    connection.shutdown()
            finally:
                connection.close()
        self.assertEqual(commands, [b'GETINFO pid\n', b'KILLAGENT\n'])

    def test_unverified_connection_cannot_send_a_shutdown(self):
        with self.server() as (path, commands):
            connection = AgentConnection(path, socket_identity(path), os.getpid())
            try:
                with self.assertRaisesRegex(ValueError, 'lacks a fresh'):
                    connection.shutdown()
            finally:
                connection.close()
        self.assertEqual(commands, [])

    def test_identity_discovery_has_no_shutdown_authority(self):
        with self.server() as (path, commands):
            connection = AgentConnection(path, socket_identity(path))
            try:
                self.assertEqual(connection.verify(), os.getpid())
                with self.assertRaisesRegex(ValueError, 'lacks a fresh'):
                    connection.shutdown()
            finally:
                connection.close()
        self.assertEqual(commands, [b'GETINFO pid\n'])

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux exposes the listening socket creator PID')
    def test_wrong_listening_socket_creator_is_rejected_before_the_pid_query(self):
        with self.server() as (path, commands):
            with self.assertRaisesRegex(ValueError, 'peer does not match'):
                AgentConnection(path, socket_identity(path), peer_pid=os.getpid() + 100000)
        self.assertEqual(commands, [])

    def test_mismatched_reported_pid_never_receives_killagent(self):
        with self.server(pid=os.getpid() + 100000) as (path, commands):
            connection = AgentConnection(path, socket_identity(path), os.getpid())
            try:
                with self.assertRaisesRegex(ValueError, 'PID differs'):
                    connection.verify()
            finally:
                connection.close()
        self.assertEqual(commands, [b'GETINFO pid\n'])

    def test_changed_socket_identity_is_refused_before_connecting(self):
        with self.server() as (path, commands):
            expected = socket_identity(path) | {'inode': 0}
            with self.assertRaisesRegex(ValueError, 'identity changed'):
                AgentConnection(path, expected, os.getpid())
        self.assertEqual(commands, [])

    def test_unknown_or_oversized_protocol_data_cannot_become_an_identity(self):
        for reply in (b'D Private-key-control-never-persist\nOK\n', b'INQUIRE PASSPHRASE\n', b'x' * 5000):
            with self.subTest(reply=reply[:8]), self.server(reply=reply) as (path, commands):
                connection = AgentConnection(path, socket_identity(path), os.getpid())
                try:
                    with self.assertRaises(ValueError) as caught:
                        connection.verify()
                    self.assertNotIn('Private-key-control', str(caught.exception))
                finally:
                    connection.close()
            self.assertNotIn(b'KILLAGENT\n', commands)

    def test_a_slow_reply_ends_observation_without_sending_shutdown(self):
        with self.server(delay=0.3) as (path, commands):
            connection = AgentConnection(path, socket_identity(path), os.getpid(), timeout=0.1)
            try:
                with self.assertRaises(TimeoutError):
                    connection.verify()
            finally:
                connection.close()
        self.assertEqual(commands, [b'GETINFO pid\n'])
