import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, call, patch


SCRIPT = Path(__file__).resolve().parents[3] / "qa" / 'cases/test-folder-io-error.py'
SPEC = importlib.util.spec_from_file_location('folder_io_error', SCRIPT)
FAULT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAULT)


class FolderIOErrorTests(unittest.TestCase):
    def setUp(self):
        self.backing = FAULT.Backing(Path('/var/tmp/lurker-folder-io-error-example'))

    def test_changed_mapper_refuses_before_native_mutation(self):
        with patch.object(self.backing, 'table', side_effect=ValueError('changed')), patch.object(FAULT, 'native') as native:
            with self.assertRaisesRegex(ValueError, 'changed'):
                self.backing.switch('old', 'new')
        native.assert_not_called()

    def test_failed_table_load_resumes_original_mapper(self):
        command_error = subprocess.CalledProcessError(1, 'dmsetup load')
        table = Mock()
        with patch.object(self.backing, 'table', table), patch.object(FAULT, 'native', side_effect=[None, command_error, None]) as native:
            with self.assertRaises(subprocess.CalledProcessError):
                self.backing.switch('old', 'new')
        name = self.backing.name
        self.assertEqual(native.call_args_list, [call('dmsetup', 'suspend', '--noflush', '--nolockfs', name, check=True),
                                                 call('dmsetup', 'load', name, '--table', 'new', check=True),
                                                 call('dmsetup', 'resume', name, check=True)])
        table.assert_called_once_with('old')

    def test_wrong_device_or_stacked_mount_is_refused(self):
        self.backing.mapper_rdev = FAULT.os.makedev(253, 4)
        row = f'20 10 253:4 / {self.backing.mount} rw,nosuid,nodev,noexec - ext4 /dev/dm-4 rw\n'
        for mountinfo in (row.replace('253:4', '253:5'), row + row.replace('20 10', '21 10'), row.replace('ext4', 'tmpfs')):
            with self.subTest(mountinfo=mountinfo), patch.object(Path, 'read_text', return_value=mountinfo):
                with self.assertRaisesRegex(ValueError, 'original mapper'):
                    self.backing.mounted()
        with patch.object(Path, 'read_text', return_value=row):
            self.assertEqual(self.backing.mounted()[0], '20')

    def test_worker_receives_retained_failure_without_reading_root_files(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as directory:
            package = Mock()
            package.verified_package.return_value = {'selected_backends': ['cryfs']}
            package.digest.return_value = 'b' * 64
            output = io.StringIO()
            with patch.object(FAULT, 'load_sibling', return_value=package), \
                    patch.object(FAULT.tempfile, 'mkdtemp', return_value=directory), \
                    patch.object(FAULT.Backing, 'prepare', side_effect=ValueError('failed preparation')), \
                    redirect_stdout(output):
                code = FAULT.campaign('/example/bin/lurker', 'cryfs', 'a' * 40, Mock(), json_output=True)
            self.assertEqual(code, 1)
            result = json.loads(output.getvalue())
            self.assertEqual(result.pop('fixture'), directory)
            self.assertEqual(result, json.loads((Path(directory) / 'result.json').read_text()))
            self.assertEqual((result['cleanup'], result['problem']), ('retained', 'failed preparation'))
