"""Opt-in real GnuPG controls for E03; the CLI boundary is an inert fixture."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest

import test_gpg_passphrase as controls


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class NativeGnuPGPassphraseControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.GnuPGPassphraseCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        self.assertEqual(set(tools), {'gpg'})
        self.assertTrue(Path(tools['gpg']).is_absolute() and os.access(tools['gpg'], os.X_OK))
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | tools)

    def verify(self, host):
        result = self.control.execute(host=host)
        first = result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion'
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'), first)

    def test_actual_symmetric_profiles_first_line_credentials_five_restorations_and_cleanup(self):
        self.verify('debian')

    def test_happy_only_policy_uses_actual_gnupg_without_touching_the_physical_mac(self):
        self.verify('macos')
