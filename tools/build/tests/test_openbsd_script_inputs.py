import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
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

    def test_private_download_is_rechecked_without_network_or_shared_mutation(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        shared = root / 'downloads'
        shared.mkdir(mode=0o700)
        record = {'sha256': hashlib.sha256(b'abc').hexdigest(), 'bytes': 3}
        source = shared / record['sha256']
        source.write_bytes(b'abc')
        output = inputs.source_input(record, root / 'first', shared)
        self.assertEqual(output.read_bytes(), b'abc')
        self.assertFalse(source.samefile(output))
        source.write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError, 'digest'):
            inputs.source_input(record, root / 'second', shared)
        source.unlink()
        source.symlink_to(output)
        with self.assertRaisesRegex(ValueError, 'link'):
            inputs.source_input(record, root / 'third', shared)
        self.fetch.assert_not_called()
        source.unlink()
        inputs.source_input(record, root / 'fourth', shared)
        self.fetch.assert_called_once_with(record, root / 'fourth')

    def test_persistent_rate_limit_still_blocks(self):
        self.fetch.side_effect = HTTPError('url', 429, '', {}, None)
        with self.assertRaises(HTTPError):
            inputs.fetch_source(inputs.GNU_BC, 'cache')
        self.assertEqual(self.fetch.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
