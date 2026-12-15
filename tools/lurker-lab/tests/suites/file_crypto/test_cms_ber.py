import unittest

from lurker_lab.suites.file_crypto.cms_ber import MAX_BYTES, MAX_DEPTH, MAX_NODES, decode, integer, oid


class CMSBERTests(unittest.TestCase):
    def test_definite_and_streamed_constructed_values_preserve_only_structure(self):
        node = decode(b'\x30\x80\x02\x01\x00\xa0\x80\x04\x03abc\x04\x02de\x00\x00\x00\x00')
        self.assertEqual(node.tag, 48)
        self.assertEqual(integer(node.children[0]), 0)
        self.assertEqual([len(part.value) for part in node.children[1].children], [3, 2])
        self.assertEqual(node.encoded_bytes, 20)

    def test_long_definite_lengths_and_zero_length_values_are_supported(self):
        node = decode(b'\x30\x81\x83\x04\x81\x80' + bytes(128))
        self.assertEqual(len(node.children[0].value), 128)
        self.assertEqual(len(decode(b'\x04\x00').value), 0)

    def test_truncation_trailing_values_and_indefinite_primitives_are_refused(self):
        for data in (b'', b'\x30', b'\x04\x02x', b'\x04\x80\x00\x00', b'\x30\x80',
                     b'\x30\x00\x00\x00', b'\x30\x02\x00\x00', b'\x1f\x01\x00',
                     b'\x04\x85\x01\x00\x00\x00\x00'):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    decode(data)

    def test_a_nested_value_cannot_consume_bytes_outside_its_parent(self):
        with self.assertRaises(ValueError):
            decode(b'\x30\x03\x04\x03xYZ')

    def test_byte_node_and_depth_limits_are_enforced(self):
        with self.assertRaises(ValueError):
            decode(bytes(MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            decode(b'\x30\x80' * (MAX_DEPTH + 2) + b'\x00\x00' * (MAX_DEPTH + 2))
        with self.assertRaises(ValueError):
            decode(b'\x30\x80' + b'\x04\x00' * MAX_NODES + b'\x00\x00')

    def test_oid_and_integer_fields_are_bounded_public_values(self):
        self.assertEqual(oid(decode(bytes.fromhex('060960864801650304012e'))), '2.16.840.1.101.3.4.1.46')
        self.assertEqual(oid(decode(bytes.fromhex('06032a0304'))), '1.2.3.4')
        self.assertEqual(integer(decode(bytes.fromhex('0203155cc0'))), 1400000)
        for data, operation in ((b'\x02\x01\xff', integer), (b'\x02\x00', integer), (b'\x06\x01\x80', oid),
                                (b'\x06\x01\x2a', integer), (b'\x04\x01x', oid)):
            with self.assertRaises(ValueError):
                operation(decode(data))
