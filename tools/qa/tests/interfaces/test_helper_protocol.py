import json
import unittest

from lurker_lab.suites.interfaces.helper_protocol import (DECODE_DIAGNOSTIC, INVALID_REQUEST, capabilities_match,
                                              helper_capabilities, helper_json, invalid_request_refused)


class HelperProtocolControls(unittest.TestCase):
    def test_all_six_profiles_require_their_own_protocol_and_no_implicit_readiness_probe(self):
        for system in ('Linux', 'Darwin', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'):
            expected = helper_capabilities(system)
            self.assertTrue(capabilities_match(helper_json(json.dumps(expected).encode()), expected))
            self.assertEqual((expected['protocol_version'], expected['folder_supervision_protocol']), (3, 1))
            self.assertEqual((expected['unlock_protocol'], expected['maintenance_protocol']), (1, 1))
            self.assertEqual(expected['vault_mode_protocol'], 2)
            self.assertFalse(capabilities_match(expected | {'vault_mode_protocol': 1}, expected))
            self.assertIsNone(expected['userspace_backend_ready'])
            self.assertIsNone(expected['userspace_backend_error'])
            self.assertEqual(expected['native_volume_listing'], None if system in {'Linux','Darwin'} else 1)
            self.assertEqual(expected['luks_session_protocol'], 2 if system == 'Linux' else None)
            self.assertEqual(expected['unprivileged_veracrypt'], system == 'Linux')
            self.assertEqual(expected['raid1c_members'], system == 'OpenBSD')
            self.assertEqual(expected['dragonfly_directory_protocol'], 1 if system == 'DragonFly' else None)
            self.assertEqual(expected['cryptomator_managed_close_protocol'], 1 if system == 'FreeBSD' else None)
            self.assertEqual(expected['cryptomator_fence_protocol'], 1 if system == 'Darwin' else None)

    def test_wrong_os_missing_added_or_wrongly_typed_capability_is_rejected(self):
        expected = helper_capabilities('Linux')
        for value in (helper_capabilities('FreeBSD'), expected | {'protocol_version': True},
                      expected | {'unlock_protocol': True}, expected | {'maintenance_protocol': 0},
                      expected | {'linux_loop_lease_protocol': True}, expected | {'keyfile_authentication': 1},
                      expected | {'userspace_backend_ready': True}, expected | {'unfrozen': True},
                      {k:v for k,v in expected.items() if k != 'luks_keyslots'}, None, []):
            self.assertFalse(capabilities_match(value, expected))

    def test_complete_decode_error_is_required_even_when_the_helper_process_exits_zero(self):
        error = DECODE_DIAGNOSTIC + 'key must be a string at line 1 column 2'
        value = {'ok':False, 'logs':[{'level':'error','message':error}], 'error':error}
        self.assertTrue(invalid_request_refused(helper_json(json.dumps(value).encode())))
        for changed in (value | {'ok':True}, value | {'ok':0}, value | {'error':'Authorization was cancelled.'},
                        value | {'logs':[]}, value | {'logs':[{'level':'warning','message':error}]},
                        value | {'logs':[{'level':'error','message':'different failure'}]},
                        value | {'logs':[{'level':'error','message':error,'extra':True}]},
                        value | {'error':DECODE_DIAGNOSTIC}, value | {'extra':None}, None, []):
            self.assertFalse(invalid_request_refused(changed))

    def test_malformed_duplicate_nonfinite_oversized_or_nonobject_json_is_not_a_response(self):
        for content in (b'', b'{invalid', b'{"ok":false,"ok":true}', b'{"x":NaN}', b'{"x":Infinity}',
                        b'[]', b'null', b'{}{}', b'{"x":"\xff"}', b' '*65537, b'['*2000, '{}', None):
            self.assertIsNone(helper_json(content))

    def test_public_invalid_request_cannot_be_decoded_as_an_action_or_secret(self):
        self.assertEqual(INVALID_REQUEST, b'{invalid\n')
        with self.assertRaises(ValueError):
            json.loads(INVALID_REQUEST)

    def test_profiles_are_independent_and_unknown_system_cannot_select_a_default(self):
        expected = helper_capabilities('Linux')
        expected['protocol_version'] = 1
        self.assertEqual(helper_capabilities('Linux')['protocol_version'], 3)
        for system in ('linux', 'unknown', None):
            with self.assertRaises(ValueError):
                helper_capabilities(system)
