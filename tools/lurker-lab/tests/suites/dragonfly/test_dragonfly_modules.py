import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lurker_lab.suites.dragonfly import dragonfly_modules as mapper


class ModulePreparation(unittest.TestCase):
    def test_prepare_only_when_inactive_and_recheck_both_targets(self):
        identity = SimpleNamespace(system="DragonFly", host_id="dragonflybsd", sudo="/usr/local/bin/sudo")
        missing = {"control": False, "targets": []}
        for before, after, code, blocked in (
                (mapper.EXPECTED, None, None, False), (missing, mapper.EXPECTED, 0, False),
                (missing, missing, 1, True), (missing, {"control": True, "targets": ["linear"]}, 0, True)):
            case = Mock(retained=[])
            case.operation.return_value = {"status": "completed", "exit": code}
            with self.subTest(after=after), patch.object(mapper, "snapshot", side_effect=[before, after]):
                mapper.prepare_mapper(case, identity, {})
                self.assertEqual(case.block.called, blocked)
                if after is None:
                    case.operation.assert_not_called()
                else:
                    case.operation.assert_called_once_with(
                        "prepare-dragonfly-mapper",
                        [identity.sudo, "-n", "--", "/bin/sh", "-c", mapper.LOAD, "lurker-lab-dragonfly-mapper"],
                        case.work, {}, timeout_seconds=60)
