import json
import unittest

from lurker_lab.suites.interfaces.helper_response import helper_response_facts


class HelperResponseControls(unittest.TestCase):
    def test_valid_operation_retains_only_declared_facts(self):
        value=helper_response_facts(b'{"ok":true,"logs":[{"level":"success","message":"opaque native output"}],"error":null}',b'')
        self.assertEqual(value,{'response_valid':True,'ok':True,'error_absent':True,'log_entries':1,
                                'stderr_empty':True,'credential_exposed':False})
        self.assertNotIn('opaque native output',json.dumps(value))

    def test_operation_error_is_not_reinterpreted_as_protocol_failure_or_success(self):
        value=helper_response_facts(b'{"ok":false,"logs":[],"error":"opaque failure"}',b'')
        self.assertEqual((value['response_valid'],value['ok'],value['error_absent']),(True,False,False))
        self.assertNotIn('opaque failure',json.dumps(value))

    def test_malformed_duplicate_extra_or_mistyped_fields_are_refused(self):
        samples=[b'not json',b'{"ok":true,"ok":false,"logs":[],"error":null}',
                 b'{"ok":1,"logs":[],"error":null}',b'{"ok":true,"logs":[],"error":null,"extra":0}',
                 b'{"ok":true,"logs":[{"level":"unknown","message":"text"}],"error":null}',
                 b'{"ok":true,"logs":[{"level":"success","message":0}],"error":null}',
                 b'{"ok":true,"logs":[],"error":false}']
        for data in samples:self.assertFalse(helper_response_facts(data,b'')['response_valid'])

    def test_literal_and_json_escaped_credentials_never_reach_facts(self):
        secret=b'Private-Secret-"-Alpha'
        for data,error in ((json.dumps({'ok':False,'logs':[],'error':secret.decode()}).encode(),b''),
                           (b'{"ok":true,"logs":[],"error":null}',secret)):
            value=helper_response_facts(data,error,[secret])
            self.assertTrue(value['credential_exposed'])
            self.assertNotIn(secret,json.dumps(value).encode())

    def test_diagnostic_output_and_response_bounds_are_explicit(self):
        self.assertFalse(helper_response_facts(b'{"ok":true,"logs":[],"error":null}',b'opaque stderr')['stderr_empty'])
        self.assertFalse(helper_response_facts(b'x'*65537,b'')['response_valid'])
