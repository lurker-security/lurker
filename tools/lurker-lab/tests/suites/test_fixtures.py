import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.fixtures import pilot_fixtures, validate_lock


class FrozenPayloadTests(unittest.TestCase):
    def test_cached_public_payload_is_bound_by_its_predefined_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "payload"
            data = b"public tool protocol payload\n"
            path.write_bytes(data)
            source = {"name": "protocol.pdf", "url": "https://invalid.example/protocol.pdf", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            with patch("lurker_lab.suites.fixtures.BITCOIN", source), patch("lurker_lab.suites.fixtures.fetch_pinned", return_value=path):
                lock, files = pilot_fixtures(temporary)
            self.assertTrue(lock["payloads"]["protocol.pdf"]["available"])
            validate_lock(lock, files)
            relative = next(iter(files))
            with self.assertRaisesRegex(ValueError, "fixed length or digest"):
                validate_lock(lock, {relative: data + b"changed"})

    def test_a_missing_or_changed_download_remains_unavailable_without_new_expectations(self):
        with patch("lurker_lab.suites.fixtures.fetch_pinned", side_effect=ValueError("changed source bytes")):
            lock, files = pilot_fixtures("unused-private-cache")
        self.assertFalse(lock["payloads"]["bitcoin.pdf"]["available"])
        self.assertEqual(lock["payloads"]["bitcoin.pdf"]["problem"], "pinned-input-unavailable")
        self.assertEqual(files, {})
        self.assertEqual(lock["payloads"]["bitcoin.pdf"]["sha256"], "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553")
        validate_lock(lock, files)

    def test_an_unplanned_payload_cannot_enter_the_round_archive(self):
        with self.assertRaisesRegex(ValueError, "unplanned"):
            validate_lock({"schema": 1, "kind": "pilot", "payloads": {}}, {"fixtures/unplanned": b"unexpected"})
