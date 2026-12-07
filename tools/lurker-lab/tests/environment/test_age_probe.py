import unittest

from lurker_lab.environment.age_probe import hybrid_header


class AgeProbeTests(unittest.TestCase):
    def test_argument_free_hybrid_stanza_is_recognized(self):
        self.assertTrue(hybrid_header(b"age-encryption.org/v1\n-> X25519MLKEM768\nencapsulation\n--- mac\npayload"))
        self.assertFalse(hybrid_header(b"age-encryption.org/v1\n-> X25519 classical\n--- mac\npayload"))
        self.assertFalse(hybrid_header(b"age-encryption.org/v1\n--- mac\n-> X25519MLKEM768\npayload"))
        self.assertFalse(hybrid_header(b"unexpected-version\n-> X25519MLKEM768\n"))


if __name__ == "__main__":
    unittest.main()
