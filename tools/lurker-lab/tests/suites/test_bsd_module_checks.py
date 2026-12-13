import unittest
from unittest.mock import Mock

from lurker_lab.suites.bsd_module_checks import CHECK_DRAGONFLY_MAPPER, check_filesystem_module


class ModuleChecks(unittest.TestCase):
    def test_missing_module_blocks_only_the_dependent_fixture_without_loading_it(self):
        for system, filesystem in (("NetBSD", "zfs"), ("NetBSD", "hammer2"), ("FreeBSD", "hammer2")):
            case = Mock(retained=[])
            case.operation.return_value = {"status": "completed", "exit": 1}
            check_filesystem_module(case, system, filesystem, {}, False)
            command = " ".join(case.operation.call_args.args[1])
            self.assertIn("modstat" if system == "NetBSD" else "kldstat", command)
            self.assertNotIn("load", command)
            case.block.assert_called_once_with("setup", {"capability": system.lower() + "." + filesystem + "-module"})

    def test_dragonfly_requires_both_targets_without_changing_the_kernel(self):
        self.assertIn("/sbin/dmsetup targets", CHECK_DRAGONFLY_MAPPER)
        self.assertIn("crypt linear", CHECK_DRAGONFLY_MAPPER)
        self.assertNotIn("kldload", CHECK_DRAGONFLY_MAPPER)

    def test_ufs_has_no_extra_module_requirement(self):
        case = Mock()
        check_filesystem_module(case, "FreeBSD", "ufs2", {}, False)
        case.operation.assert_not_called()
