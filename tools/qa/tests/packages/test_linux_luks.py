"""Inert LUKS build records for package admission controls."""

import hashlib
import json
import unittest

from lurker_lab.common.formats import linux_luks


ARTIFACTS = ["cryfs", "gocryptfs", "cryptomator", "veracrypt-userspace", "luks-userspace"]


def components(binary_sha256, needed=("libc.so.6",)):
    notices = {"cryptsetup/" + name: b"inert notice" for name in ("COPYING", "COPYING.LGPL", "AUTHORS")}
    record = {
        "schema": 1, "needed": list(needed), "target": "x86_64-linux", "version": "2.8.9", "protocol": "lurker-luks-2",
        "source_archive_sha256": "8667085a4f59174928948b501b4a2a68f7f1cce1cfe46170b8f40fa6534742b3",
        "signer_fingerprint": "2A2918243FDE46648D0686F9D9B0577BD93E98FC",
        "inputs": {name: "b" * 64 for name in ("main.c", "storage.c", "storage.h")},
        "patch_sha256": "c" * 64, "binary_sha256": binary_sha256,
        "license_files": {"licenses/" + name: hashlib.sha256(data).hexdigest() for name, data in notices.items()},
    }
    return {"share/lurker/licenses/luks-userspace/" + name: data for name, data in notices.items()} | {
        "share/lurker/provenance/luks-userspace.json": json.dumps(record).encode()}


class LinuxLuksAdmission(unittest.TestCase):
    def test_changed_provider_or_external_cryptsetup_is_refused(self):
        data = components("a" * 64)
        files = {key: {"executable": False, "sha256": hashlib.sha256(value).hexdigest()} for key, value in data.items()}
        files[linux_luks.BINARY] = {"executable": True, "sha256": "a" * 64}
        dependency = {"name": "libc.so.6", "bundled": False}
        manifest = {"files": files, "bundled_artifacts": ARTIFACTS,
                    "native_dependencies": [{"file": linux_luks.BINARY, "bundled": True, "dependencies": [dependency]}]}
        record = json.loads(data[linux_luks.PROVENANCE])
        self.assertEqual(linux_luks.verify_luks(manifest, lambda _: record), set(files))
        for key in ("target", "needed", "version", "signer_fingerprint", "protocol", "source_archive_sha256", "binary_sha256",
                    "patch_sha256", "inputs", "license_files"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                linux_luks.verify_luks(manifest, lambda _: record | {key: "wrong"})
        dependency["name"] = "libcryptsetup.so.12"
        with self.assertRaisesRegex(ValueError, "library inventory"):
            linux_luks.verify_luks(manifest, lambda _: record)
