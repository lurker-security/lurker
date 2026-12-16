from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.dragonfly_mapper import EXPECTED, prepare


class DragonFlyMapperTests(unittest.TestCase):
    def test_verify_and_repeat_apply_only_observe_the_boot(self):
        missing = {'control': False, 'targets': []}
        identity = SimpleNamespace(sudo='/usr/local/bin/sudo')
        with (tempfile.TemporaryDirectory() as journal,
              patch('lurker_lab.environment.dragonfly_mapper.snapshot', side_effect=(missing, EXPECTED)),
              patch('lurker_lab.environment.dragonfly_mapper.command') as command):
            self.assertEqual(prepare(identity, journal, apply=False), ([], missing))
            self.assertEqual(prepare(identity, journal, apply=True), ([], EXPECTED))
            command.assert_not_called()

    def test_apply_records_the_original_and_rechecked_native_targets(self):
        missing = {'control': False, 'targets': []}
        identity = SimpleNamespace(sudo='/usr/local/bin/sudo')
        with (tempfile.TemporaryDirectory() as journal,
              patch('lurker_lab.environment.dragonfly_mapper.snapshot', side_effect=(missing, EXPECTED)),
              patch('lurker_lab.environment.dragonfly_mapper.command', return_value=SimpleNamespace(returncode=0, stderr='')) as command):
            [change], observed = prepare(identity, journal, apply=True)
            self.assertEqual(observed, EXPECTED)
            self.assertEqual(change['before'], missing)
            self.assertEqual(change, read_json(Path(journal) / 'dragonfly-device-mapper.json'))
            self.assertEqual(command.call_args.args[0][:5], ['/usr/local/bin/sudo', '-n', '--', '/bin/sh', '-c'])
            self.assertEqual(change['status'], 'ready')
