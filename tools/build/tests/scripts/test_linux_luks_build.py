"""Offline controls for the isolated cryptsetup build and its admission checks."""
import importlib.util
import lzma
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[2] / "backends/build-linux-luks.py"


class LuksBuildTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("luks_builder", SCRIPT)
        self.builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.builder)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_offline_requires_every_input_and_revalidates_cached_bytes(self):
        b = self.builder
        with patch.object(b, "urlopen") as network:
            for name, (url, digest) in b.SOURCES.items():
                with self.subTest(name=name):
                    self.assertTrue(url.startswith("https://"))
                    self.assertRegex(digest, "^[0-9a-f]{64}$")
                    with self.assertRaisesRegex(RuntimeError, "Missing offline"):
                        b.fetch(self.root, name, True)
                    (self.root / name).write_bytes(b"wrong")
                    with self.assertRaisesRegex(RuntimeError, "mismatch"):
                        b.fetch(self.root, name, False)
            network.assert_not_called()

    def test_linked_cache_input_is_rejected_before_reading(self):
        b = self.builder
        (self.root / b.ARCHIVE).symlink_to(self.root / "missing")
        with self.assertRaisesRegex(RuntimeError, "Symlink"):
            b.fetch(self.root, b.ARCHIVE, True)

    def test_release_key_is_local_pinned_and_verified_before_gpgv(self):
        b = self.builder
        self.assertEqual(b.sha(b.PUBLIC_KEY.read_bytes()), b.PUBLIC_KEY_HASH)
        key = self.root / "changed.gpg"
        key.write_bytes(b.PUBLIC_KEY.read_bytes() + b"changed")
        run = Mock()
        with (patch.object(b, "PUBLIC_KEY", key),
              patch.object(b, "fetch", side_effect=[lzma.compress(b"archive"), b"sig"]),
              self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch")):
            b.signed_source(self.root, self.root, True, run)
        run.assert_not_called()

    def test_wrong_release_signer_fails_before_extraction(self):
        b = self.builder
        run = Mock()
        run.return_value.stdout = b"[GNUPG:] VALIDSIG AABBCCDD 2026-11-23\n"
        with patch.object(b, "fetch", side_effect=[lzma.compress(b"archive"), b"sig"]), \
             patch.object(b.tarfile, "open") as extract:
            with self.assertRaisesRegex(RuntimeError, "signer"):
                b.signed_source(self.root, self.root, True, run)
            extract.assert_not_called()
        self.assertEqual(run.call_args.args[0][0], "gpgv")

    def test_delta_and_backend_choices_are_pinned(self):
        b = self.builder
        # Gentoo's hardened compiler predefines the macro. Replace the
        # existing definition explicitly and retain level three with -Werror.
        index = b.CFLAGS.index("-D_FORTIFY_SOURCE=3")
        self.assertEqual(b.CFLAGS[index - 1], "-U_FORTIFY_SOURCE")
        delta = (b.NATIVE / "cryptsetup.patch").read_bytes()
        self.assertEqual(b.sha(delta), b.PATCH_HASH)
        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            b.verified(delta + b"changed", b.PATCH_HASH, "cryptsetup.patch")
        for option in ("--disable-keyring", "--disable-kernel_crypto", "--disable-external-tokens",
                       "--disable-hw-opal", "--disable-luks2-reencryption", "--with-crypto_backend=gcrypt"):
            self.assertIn(option, b.OPTIONS)

    def test_skipped_algorithm_does_not_count_as_a_known_answer(self):
        output = "argon2id [OK] pbkdf2-sha512 [OK] [aes-xts,512bits][serpent-xts,512bits][twofish-xts,512bits]"
        self.builder.check_vectors(output)
        for name in ("aes", "serpent", "twofish", "argon2id", "pbkdf2-sha512"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "known-answer"):
                self.builder.check_vectors(output.replace(name, "N/A"))


if __name__ == "__main__":
    unittest.main()
