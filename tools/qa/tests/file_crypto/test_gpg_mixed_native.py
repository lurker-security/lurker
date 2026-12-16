"""Opt-in native E05 crypto controls; the CLI boundary remains inert."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest

from file_crypto import test_gpg_mixed as controls


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class NativeGnuPGMixedControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.GnuPGMixedCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        self.assertEqual(set(tools), {'gpg'})
        self.assertTrue(Path(tools['gpg']).is_absolute() and os.access(tools['gpg'], os.X_OK))
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | tools)

    def verify(self, host):
        result = self.control.execute(host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'),
                         result['steps'][-1]['id'] if result['steps'] else 'no-executed-assertion')

    def test_native_two_recipient_mixed_envelope_seven_restorations_and_wrong_credential_refusal(self):
        self.verify('debian')

    def test_mac_recipe_with_native_crypto_and_wrong_credential(self):
        self.verify('macos')
