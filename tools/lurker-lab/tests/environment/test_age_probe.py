import unittest

from lurker_lab.common.checks.age_probe import hybrid_header


class AgeProbeTests(unittest.TestCase):
    def test_upstream_hybrid_stanza_type_and_argument_are_required(self):
        self.assertTrue(hybrid_header(b"age-encryption.org/v1\n-> mlkem768x25519 encapsulation\nwrapped-key\n--- mac\npayload"))
        self.assertFalse(hybrid_header(b"age-encryption.org/v1\n-> mlkem768x25519\nwrapped-key\n--- mac\npayload"))
        self.assertFalse(hybrid_header(b"age-encryption.org/v1\n-> X25519 classical\n--- mac\npayload"))
        self.assertFalse(hybrid_header(b"age-encryption.org/v1\n--- mac\n-> mlkem768x25519 encapsulation\npayload"))
        self.assertFalse(hybrid_header(b"unexpected-version\n-> mlkem768x25519 encapsulation\n"))


if __name__ == "__main__":
    unittest.main()
