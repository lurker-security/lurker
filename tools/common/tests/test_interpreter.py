import subprocess
import sys
from types import SimpleNamespace
import unittest

from lurker_lab.common.interpreter import resolve


class InterpreterTests(unittest.TestCase):
    def test_only_configured_python_is_eligible(self):
        def shell(script, args):
            return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True, capture_output=True)
        tools = {"python": sys.executable}
        transport = SimpleNamespace(host=SimpleNamespace(tools=tools), shell=shell)
        self.assertEqual(resolve(transport)["python"], sys.executable)
        tools["python"] = "/missing/interpreter"
        self.assertFalse(resolve(transport)["python"])
