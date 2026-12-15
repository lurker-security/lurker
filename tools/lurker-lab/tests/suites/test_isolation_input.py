import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_input import public_input_bytes, public_input_packet, seed_public_input


class IsolationInputControls(unittest.TestCase):
    def setUp(self):
        self.data = b'%PDF-public-control\n'
        self.pin = {'bytes': len(self.data), 'sha256': hashlib.sha256(self.data).hexdigest()}
        self.patched = patch('lurker_lab.suites.file_crypto.isolation_input.BITCOIN', self.pin)
        self.patched.start()
        self.addCleanup(self.patched.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.payload = self.root/'work/payload'
        self.payload.mkdir(parents=True, mode=0o700)
        self.payload.parent.chmod(0o700)
        os.chown(self.payload.parent, -1, os.getgid())
        os.chown(self.payload, -1, os.getgid())
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.packet = public_input_packet(self.data)

    def seed(self, packet=None):
        return seed_public_input(self.fd, self.packet if packet is None else packet, os.getuid(), os.getgid())

    def test_packet_round_trip_binds_exact_public_bytes(self):
        self.assertEqual(public_input_bytes(self.packet), self.data)
        for data in (self.data[:-1], b'x'*len(self.data), bytearray(self.data), 'not bytes'):
            with self.assertRaisesRegex(ValueError, 'pinned PDF'):
                public_input_packet(data)

    def test_packet_refuses_path_digest_size_and_secret_fields(self):
        for change in ({'schema': True}, {'schema': 2}, {'name': '../input.pdf'}, {'path': '/etc/passwd'},
                       {'sha256': self.pin['sha256']}, {'bytes': len(self.data)}, {'password': 'private'},
                       {'encoding': 'raw'}, {'data': ''}, {'data': self.packet['data'] + 'A'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.seed(self.packet | change)
        self.assertEqual(list(self.payload.iterdir()), [])

    def test_noncanonical_base64_and_changed_same_length_input_refuse(self):
        # Twenty bytes have one padding character. Alternate unused bits
        # decode to the same bytes but do not have the canonical spelling.
        alternate = self.packet['data'][:-2] + 'p='
        self.assertEqual(base64.b64decode(alternate), self.data)
        for value in (alternate, '\N{SNOWMAN}' + self.packet['data'][1:],
                      '*' + self.packet['data'][1:], base64.b64encode(b'x'*len(self.data)).decode()):
            with self.assertRaises(ValueError):
                public_input_bytes(self.packet | {'data': value})

    def test_private_copy_has_exact_bytes_owner_and_descriptor_identity(self):
        result = self.seed()
        target = self.payload/'input.pdf'
        info = target.stat()
        self.assertEqual(target.read_bytes(), self.data)
        self.assertEqual((info.st_mode & 0o7777, info.st_uid, info.st_gid, info.st_nlink),
                         (0o600, os.getuid(), os.getgid(), 1))
        self.assertEqual(result['path'], '/work/payload/input.pdf')
        self.assertEqual((result['device'], result['inode']), (info.st_dev, info.st_ino))
        self.assertEqual(result['sha256'], self.pin['sha256'])

    def test_short_writes_are_completed_and_zero_progress_is_retained(self):
        write = os.write
        with patch('lurker_lab.suites.file_crypto.isolation_input.os.write', side_effect=lambda fd, data: write(fd, data[:3])):
            self.seed()
        self.assertEqual((self.payload/'input.pdf').read_bytes(), self.data)
        (self.payload/'input.pdf').unlink()
        with patch('lurker_lab.suites.file_crypto.isolation_input.os.write', return_value=0), self.assertRaisesRegex(ValueError, 'advance'):
            self.seed()
        self.assertEqual((self.payload/'input.pdf').read_bytes(), b'')
        with self.assertRaisesRegex(ValueError, 'empty payload'):
            self.seed()

    def test_existing_file_symlink_fifo_and_foreign_entry_are_never_overwritten(self):
        target = self.payload/'input.pdf'
        for kind in ('file', 'link', 'fifo', 'foreign'):
            path = self.payload/'foreign' if kind == 'foreign' else target
            if kind in {'file', 'foreign'}:
                path.write_bytes(b'original')
            elif kind == 'link':
                path.symlink_to('/etc/passwd')
            else:
                os.mkfifo(path, 0o600)
            identity = path.lstat()
            with self.assertRaisesRegex(ValueError, 'empty payload'):
                self.seed()
            self.assertEqual(identity, path.lstat())
            path.unlink()

    def test_linked_or_public_parent_cannot_be_used(self):
        self.payload.rmdir()
        self.payload.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.seed()
        self.payload.unlink()
        self.payload.mkdir(mode=0o700)
        os.chown(self.payload, -1, os.getgid())
        for path in (self.payload, self.payload.parent):
            path.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'private login owner'):
                self.seed()
            path.chmod(0o700)

    def test_invalid_login_owner_refuses_before_opening_output(self):
        for uid, gid in ((0, os.getgid()), (True, os.getgid()), (os.getuid(), -1)):
            with self.assertRaisesRegex(ValueError, 'non-root login'):
                seed_public_input(self.fd, self.packet, uid, gid)
        self.assertEqual(list(self.payload.iterdir()), [])
