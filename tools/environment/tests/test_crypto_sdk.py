from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import Host
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment import crypto_sdk as sdk, sdks


class CryptoSDKTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cache = Path(temp.name)
        self.host = Host("debian", "local", {}, {}, 2, ())

    def prepare(self, apply):
        return sdk.prepare(self.host, None, {}, self.cache, self.cache, apply=apply)

    def test_baseline_apply_selects_installed_or_configured_tools_without_private_pq_builds(self):
        host = replace(self.host, tools={"openssl": "/configured/openssl"})
        with ExitStack() as stack:
            for module in (sdks.uv_sdk, sdks.rust_sdk, sdks.go_sdk, sdks.java_sdk, sdks.dragonfly_sdk,
                           sdks.direnv_sdk, sdks.age_sdk):
                stack.enter_context(patch.object(module, "prepare", return_value=({}, [], [])))
            private = stack.enter_context(patch.object(sdk, "prepare"))
            resolve = stack.enter_context(patch.object(sdks, "resolve_tool", return_value="/usr/bin/gpg"))
            selected, _, _, _ = sdks.prepare(host, None, {}, self.cache, self.cache, apply=True, select_python=False)
            self.assertEqual(selected.tools, {"openssl": "/configured/openssl", "gpg": "/usr/bin/gpg"})
            resolve.assert_called_once()
            private.assert_not_called()

    def test_read_only_and_explicit_tools_never_build(self):
        with patch.object(sdk, "install") as build:
            self.assertEqual(self.prepare(False), ({}, [], []))
            self.host = replace(self.host, tools={"openssl": "/missing/ssl", "gpg": "/missing/gpg"})
            self.assertEqual(self.prepare(True), ({}, [], []))
            build.assert_not_called()

    def test_require_the_exact_operation(self):
        with patch.object(sdk.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"--require-pqc-encryption\ncfg:version:2.5.5\n"
            run.return_value.stderr = b"  -recip_kdf val\n"
            self.assertFalse(sdk.supported("gpg", "/gpg", {}))
            run.return_value.stdout = b"--require-pqc-encryption\ncfg:version:2.5.14\n"
            self.assertTrue(sdk.supported("gpg", "/gpg", {}))
            self.assertTrue(sdk.supported("openssl", "/openssl", {}))
            run.return_value.stderr = b"-recip_kdf_other"
            self.assertFalse(sdk.supported("openssl", "/openssl", {}))
            run.return_value.returncode = 1
            self.assertFalse(sdk.supported("gpg", "/gpg", {}))

    def test_only_missing_provider_is_built_and_reused(self):
        target = self.cache / "sdks/gpg" / sdk.SOURCES["gpg"]["version"]
        binary = target / "bin/gpg"

        def install(name, *_args):
            self.assertEqual(name, "gpg")
            binary.parent.mkdir(parents=True)
            target.chmod(0o700)
            binary.write_bytes(b"native")
            atomic_json(target / "sdk.json", {"source": sdk.SOURCES[name], "sha256": sha256_file(binary)})
            return {"id": name}

        with patch.object(sdk, "supported", side_effect=lambda name, *_: name == "openssl"), \
             patch.object(sdk, "install", side_effect=install) as build:
            self.assertEqual(self.prepare(True), ({"gpg": str(binary)}, [{"id": "gpg"}], []))
            self.assertEqual(self.prepare(False), ({"gpg": str(binary)}, [], []))
            binary.write_bytes(b"changed")
            paths, _, blockers = self.prepare(True)
            self.assertEqual(paths, {})
            self.assertIn("digest mismatch", blockers[0]["action"])
            build.assert_called_once()

    def test_one_tool_failure_does_not_cancel_other_checks(self):
        with patch.object(sdk, "supported", return_value=False), \
             patch.object(sdk, "install", side_effect=RuntimeError("failed")):
            paths, _, records = self.prepare(True)
        self.assertEqual(paths, {})
        self.assertEqual([row["id"] for row in records], ["sdk.gpg", "sdk.openssl"])
        self.assertTrue(all(row["status"] == "blocked" for row in records))
