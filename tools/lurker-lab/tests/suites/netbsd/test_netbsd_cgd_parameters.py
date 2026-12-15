import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.netbsd.netbsd_cgd_parameters import cgd_parameters, read_cgd_sidecar


SIDE_CAR = (
    b"algorithm aes-xts;\n"
    b"iv-method encblkno1;\n"
    b"keylength 512;\n"
    b"verify_method ffs;\n"
    b"keygen argon2id {\n"
    b" iterations 3;\n"
    b" memory 262144;\n"
    b" parallelism 2;\n"
    b" version 19;\n"
    b" salt AAAAgOI5SzGcFVKg64hWP3CRq2E=;\n"
    b"};\n"
)


class NetBSDCgdParametersTests(unittest.TestCase):
    def test_default_sidecar_records_ffs_verifier_and_original_bytes(self):
        value = cgd_parameters(SIDE_CAR)
        self.assertEqual(value["verification"], "ffs")
        self.assertEqual(value["sha256"], hashlib.sha256(SIDE_CAR).hexdigest())
        self.assertEqual(value["salt_bits"], 128)

    def test_other_verifiers_and_changed_parameters_are_rejected(self):
        for previous, changed in ((b"ffs", b"disklabel"), (b"262144", b"4096"),
                                  (b"keylength 512", b"keylength 256")):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                cgd_parameters(SIDE_CAR.replace(previous, changed))

    def test_non_ffs_fixture_accepts_only_the_exact_planned_disklabel_verifier(self):
        disklabel = SIDE_CAR.replace(b"verify_method ffs;", b"verify_method disklabel;")
        self.assertEqual(cgd_parameters(disklabel, verification="disklabel")["verification"], "disklabel")
        for mismatched in (SIDE_CAR, disklabel.replace(b"disklabel", b"shell_cmd")):
            with self.subTest(sidecar=mismatched), self.assertRaises(ValueError):
                cgd_parameters(mismatched, verification="disklabel")

    def test_a_valid_base64_value_still_requires_the_native_length_field(self):
        bad_salt = base64.b64encode((127).to_bytes(4, "big") + bytes(16))
        with self.assertRaisesRegex(ValueError, "128-bit"):
            cgd_parameters(SIDE_CAR.replace(b"AAAAgOI5SzGcFVKg64hWP3CRq2E=", bad_salt))

    def test_digest_distinguishes_sidecars_with_the_same_profile(self):
        other_salt = base64.b64encode((128).to_bytes(4, "big") + bytes(16))
        original = cgd_parameters(SIDE_CAR)
        changed = cgd_parameters(SIDE_CAR.replace(b"AAAAgOI5SzGcFVKg64hWP3CRq2E=", other_salt))
        self.assertNotEqual(original.pop("sha256"), changed.pop("sha256"))
        self.assertEqual(original, changed)

    @unittest.skipIf(os.getuid() == 0, "requires an ordinary login account")
    def test_sidecar_must_be_a_private_single_link_within_the_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            leaf = root / "image.cgdparams"
            leaf.write_bytes(SIDE_CAR)
            leaf.chmod(0o600)
            os.utime(leaf, (1, 2))
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                observed = read_cgd_sidecar(directory, "image", os.getuid(), os.getgid())
                self.assertEqual(observed["inode"], leaf.stat().st_ino)
                self.assertEqual(observed["profile"], cgd_parameters(SIDE_CAR))
                duplicate = root / "copy"
                os.link(leaf, duplicate)
                with self.assertRaisesRegex(ValueError, "private file"):
                    read_cgd_sidecar(directory, "image", os.getuid(), os.getgid())
                leaf.unlink()
                leaf.symlink_to(duplicate)
                with self.assertRaises(OSError):
                    read_cgd_sidecar(directory, "image", os.getuid(), os.getgid())
            finally:
                os.close(directory)
