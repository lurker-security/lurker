import base64
import io
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.age_metadata import HEADER_LIMIT, observe_header, recipient_profile


def encoded(data):
    return base64.b64encode(data).rstrip(b"=")


def stanza(tag=b"mlkem768x25519", argument=None, body=None):
    argument = encoded(bytes(1120)) if argument is None else argument
    body = bytes(32) if body is None else body
    text = encoded(body)
    wrapped = b"\n".join(text[i:i + 64] for i in range(0, len(text), 64))
    if len(text) % 64 == 0:
        wrapped += b"\n" if text else b""
    return b"-> " + tag + b" " + argument + b"\n" + wrapped + b"\n"


def header(stanzas):
    return b"age-encryption.org/v1\n" + stanzas + b"--- " + encoded(bytes(32)) + b"\n"


class AgeMetadataTests(unittest.TestCase):
    def test_two_hybrid_recipients_are_counted_without_publishing_wrapped_keys(self):
        result = observe_header(io.BytesIO(header(stanza() * 2)))
        self.assertEqual(result, {"schema": 1, "valid": True, "hybrid_recipients": 2,
                                  "grease_stanzas": 0, "other_recipients": 0, "hybrid_shapes": True})

    def test_rust_ignorable_stanza_is_separate_from_real_recipients(self):
        result = observe_header(io.BytesIO(header(stanza() * 2 + stanza(b"fixture-grease", b"tag", bytes(96)))))
        self.assertTrue(result['valid'])
        self.assertEqual((result['hybrid_recipients'], result['grease_stanzas'], result['other_recipients']), (2, 1, 0))

    def test_classical_and_unknown_types_cannot_count_as_hybrid(self):
        for tag in (b"X25519", b"scrypt", b"arbitrary-private-key-fixture"):
            with self.subTest(tag=tag):
                result = observe_header(io.BytesIO(header(stanza() + stanza(tag))))
                self.assertEqual((result['hybrid_recipients'], result['other_recipients']), (1, 1))
                self.assertNotIn(tag.decode(), str(result))

    def test_hybrid_argument_and_wrapped_key_lengths_are_checked(self):
        for value in (stanza(argument=encoded(bytes(1119))), stanza(body=bytes(31)), stanza(argument=b"a b")):
            result = observe_header(io.BytesIO(header(value)))
            self.assertTrue(result['valid'])
            self.assertFalse(result['hybrid_shapes'])

    def test_noncanonical_base64_and_incomplete_stanzas_are_invalid(self):
        for data in (header(stanza()).replace(b"AAAA\n---", b"AAAB\n---"),
                     header(stanza(argument=b"A=")), header(stanza()).replace(b"\n--- ", b"--- "),
                     header(stanza()).replace(b"age-encryption.org/v1\n", b"age-encryption.org/v1\r\n"),
                     header(stanza()).replace(b"-> ", b"->  "), header(b""), header(stanza())[:-1]):
            with self.subTest(data=data[:25]):
                self.assertFalse(observe_header(io.BytesIO(data))['valid'])

    def test_parser_stops_at_footer_without_reading_payload(self):
        data = header(stanza())
        stream = io.BytesIO(data + b"Private-payload-control")
        self.assertTrue(observe_header(stream)['valid'])
        self.assertEqual(stream.tell(), len(data))

    def test_oversized_or_unbounded_headers_are_rejected(self):
        for data in (b"x" * (HEADER_LIMIT + 10), header(stanza() * 33)):
            stream = io.BytesIO(data)
            self.assertFalse(observe_header(stream)['valid'])
            self.assertLessEqual(stream.tell(), HEADER_LIMIT + 1)

    def test_private_or_malformed_input_is_never_echoed(self):
        private = b"AGE-SECRET-KEY-PRIVATE-CONTROL-129347"
        result = observe_header(io.BytesIO(private + b"\n"))
        self.assertEqual(result, {"schema": 1, "valid": False, "problem": "malformed-age-header"})
        self.assertNotIn(private.decode(), str(result))

    def test_observation_does_not_follow_a_candidate_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'cipher'
            original = Path(directory) / 'original'
            original.write_bytes(header(stanza()))
            path.symlink_to(original)
            self.assertFalse(recipient_profile(path)['valid'])
            self.assertTrue(recipient_profile(original)['valid'])

    def test_nonregular_candidate_output_cannot_block_the_observer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'cipher'
            os.mkfifo(path, mode=0o600)
            self.assertEqual(recipient_profile(path), {'schema': 1, 'valid': False, 'problem': 'age-output-unavailable'})
