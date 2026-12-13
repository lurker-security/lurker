import unittest

from lurker_lab.suites.conformance_campaign import DESCRIPTOR, conformance_recipe, proof_matches


class ConformanceProofTests(unittest.TestCase):
    def setUp(self):
        self.base = {"schema": 1, "source_commit": "a" * 40, "binary_sha256": "b" * 64, "backend": "raid1c"}
        self.inputs = ("a" * 40, "b" * 64, 501)

    def test_restore_both_payload_reads_and_descriptor(self):
        recipe = conformance_recipe("openbsd", DESCRIPTOR)
        report = self.base | dict(original_sha256="1" * 64, explicit_sha256="1" * 64, auto_sha256="1" * 64,
                                  restored_descriptor_sha256="2" * 64)
        self.assertTrue(proof_matches(report, recipe, *self.inputs))
        for key in ("explicit_sha256", "auto_sha256", "original_sha256", "restored_descriptor_sha256"):
            self.assertFalse(proof_matches(report | {key: None if key != "restored_descriptor_sha256" else ""},
                                           recipe, *self.inputs))
        with self.assertRaises(ValueError):
            proof_matches(report | {"binary_sha256": "0" * 64}, recipe, *self.inputs)

    def test_profile_must_be_read_by_the_login_user_with_same_browser(self):
        recipe = conformance_recipe("openbsd", "firefox")
        profile = dict(uid=501, sha256="4" * 64, read_sha256="3" * 64, write_sha256="3" * 64)
        self.assertTrue(proof_matches(self.base | {"firefox": profile}, recipe, *self.inputs, "4" * 64))
        for change in ({"uid": 0}, {"read_sha256": "5" * 64}, {"sha256": "6" * 64}):
            self.assertFalse(proof_matches(self.base | {"firefox": profile | change}, recipe, *self.inputs, "4" * 64))
        with self.assertRaises(ValueError):
            conformance_recipe("macos", "firefox")
