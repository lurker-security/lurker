from unittest import TestCase
from unittest.mock import call, patch
from urllib.error import HTTPError

from lurker_lab.build import openbsd_script_inputs as inputs


class OpenBSDInputTests(TestCase):
    def setUp(self):
        self.fetch = self.enterContext(patch.object(inputs, 'fetch_pinned'))
        self.sleep = self.enterContext(patch.object(inputs.time, 'sleep'))

    def test_limited_retry_checks_the_same_pin_and_respects_server_delay(self):
        self.fetch.side_effect = [HTTPError('url', 429, '', {'Retry-After': '45'}, None),
                                  HTTPError('url', 429, '', {}, None), 'download']
        self.assertEqual(inputs.fetch_source(inputs.GNU_BC, 'cache'), 'download')
        self.assertEqual(self.fetch.call_args_list, [call(inputs.GNU_BC, 'cache')] * 3)
        self.assertEqual(self.sleep.call_args_list, [call(45), call(60)])

    def test_long_or_malformed_delays_and_integrity_failures_stop(self):
        for error in (HTTPError('url', 429, '', {'Retry-After': '91'}, None),
                      HTTPError('url', 429, '', {'Retry-After': 'later'}, None),
                      HTTPError('url', 403, '', {}, None), ValueError('bad digest')):
            self.fetch.side_effect = error
            with self.assertRaises(type(error)):
                inputs.fetch_source(inputs.GNU_BC, 'cache')
            self.sleep.assert_not_called()

    def test_persistent_rate_limit_still_blocks(self):
        self.fetch.side_effect = HTTPError('url', 429, '', {}, None)
        with self.assertRaises(HTTPError):
            inputs.fetch_source(inputs.GNU_BC, 'cache')
        self.assertEqual(self.fetch.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
