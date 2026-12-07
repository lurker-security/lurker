from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.operations import execute_case, supported_operations


class NativeOperationAdmissionTests(unittest.TestCase):
    def test_scope_admits_only_implemented_native_package_adapters(self):
        self.assertEqual(len(supported_operations("debian")), 8)
        self.assertEqual(supported_operations("ubuntu"), supported_operations("debian"))
        self.assertNotIn("package-install", supported_operations("freebsd"))
        self.assertNotIn("release-build", supported_operations("macos"))
        with self.assertRaisesRegex(ValueError, "unknown native"):
            supported_operations("unknown")

    def test_unsupported_native_action_is_rejected_before_calling_a_builder(self):
        case = SimpleNamespace(recipe={"operation": "release-build"})
        context = {"inputs": None, "identity": SimpleNamespace(host_id="macos"), "state": {}}
        with patch("lurker_lab.suites.operations.build_unix", side_effect=AssertionError("must not dispatch")):
            with self.assertRaisesRegex(ValueError, "not implemented"):
                execute_case(case, context)
