"""Opt-in native upstream controls; these never qualify a Lurker artifact."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest

import test_age_recipients as controls


NATIVE_CLI = r'''import os,pathlib,sys
tools=TOOLS
args=sys.argv[1:]
source,destination=args[-2:]
if args[0]=='encrypt':
 recipients=[args[i+1] for i,value in enumerate(args) if value=='--public-key']
 if any(not pathlib.Path(path).read_bytes().strip().startswith(b'age1pq1') for path in recipients):
  print(DIAGNOSTIC)
  raise SystemExit(7)
 command=[tools['age']]
 for path in recipients:command+=['-R',path]
 command+=['-o',destination,source]
else:
 command=[tools['age'],'-d','-i',args[args.index('--private-key')+1],'-o',destination,source]
os.umask(0o077)
os.execv(command[0],command)
'''


@unittest.skipUnless(os.environ.get('LURKER_LAB_AGE_TOOLS'), 'native upstream age tools were not explicitly assigned')
class NativeAgeReferenceControls(unittest.TestCase):
    def setUp(self):
        self.control = controls.AgeRecipientCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        tools = json.loads(Path(os.environ['LURKER_LAB_AGE_TOOLS']).read_text())
        self.assertEqual(set(tools), {'age', 'age-keygen'})
        for path in tools.values():
            self.assertTrue(Path(path).is_absolute() and os.access(path, os.X_OK))
        self.control.inputs = replace(self.control.inputs, tools=self.control.inputs.tools | tools)
        code = NATIVE_CLI.replace('TOOLS', repr(tools)).replace('DIAGNOSTIC', repr(controls.CLASSICAL_DIAGNOSTIC))
        self.control.fixture.executable('lurker', code)

    def verify(self, host):
        result, _ = self.control.execute(host=host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        for root in (self.control.case.work, self.control.case.result_root):
            for path in root.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    self.assertNotIn(b'AGE-SECRET-KEY-', data, str(path))
                    self.assertNotIn(b'4147452d5345435245542d4b45592d', data, str(path))

    def test_actual_hybrid_keys_two_recipient_stanzas_four_restorations_and_cleanup(self):
        self.verify('debian')

    def test_happy_only_policy_uses_actual_crypto_without_a_classical_rejection(self):
        # Exercise policy on the assigned VM; this is not native Mac acceptance.
        self.verify('macos')
