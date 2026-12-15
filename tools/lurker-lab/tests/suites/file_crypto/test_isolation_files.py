import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.elf_runtime import observe_elf
from lurker_lab.suites.file_crypto.isolation_files import copy_runtime_file, validate_runtime_file
from packages.test_elf_runtime import write_elf


class IsolationFileControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.source = write_elf(self.base / 'native-source')
        self.root = self.base / 'root'
        self.root.mkdir(mode=0o700)
        self.descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.descriptor)
        self.record = observe_elf(str(self.source))
        self.record['path'] = '/usr/bin/isolated-program'

    def existing_parent(self):
        # Preserve the private fixture even when another control sets umask 0.
        previous = os.umask(0)
        try:
            (self.root / 'usr').mkdir(mode=0o700)
            (self.root / 'usr/bin').mkdir(mode=0o700)
        finally:
            os.umask(previous)

    def test_copy_preserves_source_and_publishes_one_plain_owned_executable(self):
        before = observe_elf(str(self.source))
        result = copy_runtime_file(self.descriptor, self.record, os.getuid())
        target = self.root / 'usr/bin/isolated-program'
        self.assertEqual(target.read_bytes(), self.source.read_bytes())
        self.assertEqual(result['sha256'], before['sha256'])
        self.assertEqual(result['uid'], os.geteuid())
        self.assertEqual(result['mode'], 0o755)
        self.assertEqual(observe_elf(str(self.source)), before)
        self.assertNotEqual(result['inode'], before['identity']['inode'])

    def test_existing_destination_is_never_replaced(self):
        target = self.root / 'usr/bin/isolated-program'
        self.existing_parent()
        target.write_bytes(b'original destination')
        original = target.stat()
        with self.assertRaises(FileExistsError):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertEqual(target.read_bytes(), b'original destination')
        self.assertEqual(target.stat().st_ino, original.st_ino)

    def test_symlink_parent_cannot_escape_the_owned_root(self):
        outside = self.base / 'outside'
        outside.mkdir()
        (self.root / 'usr').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertEqual(list(outside.iterdir()), [])

    def test_symlink_destination_cannot_change_an_external_target(self):
        outside = self.base / 'external-target'
        outside.write_bytes(b'preserve external bytes')
        target = self.root / 'usr/bin/isolated-program'
        self.existing_parent()
        target.symlink_to(outside)
        with self.assertRaises(FileExistsError):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertEqual(outside.read_bytes(), b'preserve external bytes')

    def test_wrong_digest_leaves_an_unpublished_private_partial_for_owned_recovery(self):
        self.record['sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'changed during copy'):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        target = self.root / 'usr/bin/isolated-program'
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.source.read_bytes(), target.read_bytes())

    def test_changed_source_is_rejected_before_a_destination_is_created(self):
        with self.source.open('ab') as output:
            output.write(b'changed source bytes')
        with self.assertRaisesRegex(ValueError, 'differs before copy'):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertFalse((self.root / 'usr').exists())

    def test_short_writes_are_completed_without_changing_the_declared_hash(self):
        write = os.write
        def short(descriptor, data):
            return write(descriptor, data[:3])
        with patch('lurker_lab.suites.file_crypto.isolation_files.os.write', side_effect=short):
            result = copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertEqual(result['sha256'], self.record['sha256'])

    def test_unowned_or_writable_existing_parent_is_refused(self):
        parent = self.root / 'usr'
        parent.mkdir(mode=0o777)
        parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'directory owner, mode'):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertFalse((parent / 'bin').exists())

    def test_safe_native_group_inheritance_does_not_require_the_process_primary_group(self):
        with patch('lurker_lab.suites.file_crypto.isolation_files.os.getegid', return_value=os.getegid() + 1):
            result = copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertEqual(result['uid'], os.geteuid())
        self.assertEqual(result['mode'], 0o755)
        self.assertEqual(result['gid'], (self.root / 'usr/bin/isolated-program').stat().st_gid)

    def test_record_rejects_traversal_reserved_roots_modes_and_unknown_fields(self):
        for field, value in (('path', '/usr/../etc/passwd'), ('path', '/dev/tty'), ('source', '/etc/shadow'), ('sha256', 'bad')):
            changed = copy.deepcopy(self.record)
            changed[field] = value
            with self.assertRaises(ValueError):
                validate_runtime_file(changed, os.getuid())
        for mode in (0o100600, 0o104755, 0o100775):
            changed = copy.deepcopy(self.record)
            changed['identity']['mode'] = mode
            with self.assertRaises(ValueError):
                validate_runtime_file(changed, os.getuid())
        changed = copy.deepcopy(self.record)
        changed['extra'] = 'not permitted'
        with self.assertRaises(ValueError):
            validate_runtime_file(changed, os.getuid())

    def test_fifo_source_replacement_is_refused_without_reading_it(self):
        self.source.unlink()
        os.mkfifo(self.source, 0o600)
        with self.assertRaisesRegex(ValueError, 'differs before copy'):
            copy_runtime_file(self.descriptor, self.record, os.getuid())
        self.assertFalse((self.root / 'usr').exists())
