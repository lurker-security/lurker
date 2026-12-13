import hashlib
import unittest
from unittest.mock import patch

from lurker_lab.suites.fixtures import pilot_fixtures, validate_lock


class FrozenPayloadTests(unittest.TestCase):
    def test_pilot_uses_the_bundled_bitcoin_pdf_offline(self):
        with patch("socket.socket.connect", side_effect=AssertionError("unexpected network access")):
            lock, files = pilot_fixtures()
        self.assertEqual(set(lock["payloads"]), {"bitcoin.pdf"})
        record = lock["payloads"]["bitcoin.pdf"]
        self.assertTrue(record["available"])
        data = files[record["path"]]
        self.assertEqual(hashlib.sha256(data).hexdigest(), record["sha256"])
        validate_lock(lock, files)
        with self.assertRaisesRegex(ValueError, "fixed length or digest"):
            validate_lock(lock, {record["path"]: data + b"changed"})

    def test_changed_pdf_remains_unavailable_without_new_expectations(self):
        with patch("lurker_lab.suites.fixtures.bundled_pdf", return_value=b"changed source bytes"):
            lock, files = pilot_fixtures()
        self.assertFalse(lock["payloads"]["bitcoin.pdf"]["available"])
        self.assertEqual(lock["payloads"]["bitcoin.pdf"]["problem"], "pinned-input-unavailable")
        self.assertEqual(files, {})
        self.assertEqual(lock["payloads"]["bitcoin.pdf"]["sha256"], "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553")
        validate_lock(lock, files)

    def test_an_unplanned_payload_cannot_enter_the_round_archive(self):
        with self.assertRaisesRegex(ValueError, "unplanned"):
            validate_lock({"schema": 1, "kind": "pilot", "payloads": {}}, {"fixtures/unplanned": b"unexpected"})
