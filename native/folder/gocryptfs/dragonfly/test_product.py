"""Qualification input checks; no encryption, privileged execution or mounts."""
from contextlib import redirect_stdout
import hashlib
import io
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import product


class InstalledProductTests(unittest.TestCase):
    def test_worker_observation_requires_the_registered_pid_and_birth(self):
        process = {"pid": 51, "birth": "123456:20"}
        native = {"pid": 51, "birth_sec": 123456, "birth_usec": 20, "zombie": False,
                  "uid": 1401, "ruid": 1401, "svuid": 1401}
        self.assertTrue(product.worker_identity_matches(process, native, 1401))
        for mismatch in ({"pid": 52}, {"birth_usec": 21}, {"svuid": 0}, {"zombie": True}, {"zombie": None}):
            with self.subTest(mismatch=mismatch):
                self.assertFalse(product.worker_identity_matches(process, native | mismatch, 1401))

    def test_cli_and_helper_receive_the_assigned_fixture_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            fixture, payload = root / "plain-backing", root / "payload"
            fixture.mkdir()
            payload.mkdir()
            prefix = root / "program"
            argv = ["product.py", "--fixture-root", str(fixture), "--payload", str(payload)]
            children = [Mock(pid=123, returncode=0, **{"communicate.return_value": (output, b"")})
                        for output in (b"", b"", b'{"ok":false}')]
            with patch.object(product.sys, "argv", argv), \
                 patch.dict(product.os.environ, {"LURKER_TEST_JOB_DIR": str(root), "LURKER_TEST_SOURCE_COMMIT": "a" * 40}), \
                 patch.object(product, "install_product", return_value=(prefix, {"source": "a" * 40})), \
                 patch.object(product.subprocess, "Popen", side_effect=children) as launch, \
                 redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(RuntimeError, "Shared helper refused"):
                product.main()
            first, reopen, helper = [call.args[0] for call in launch.call_args_list]
            for command in (first, reopen):
                self.assertEqual(command[command.index("--root") + 1], str(fixture))
                self.assertEqual(command[command.index("--payload") + 1], str(payload))
            self.assertNotIn("--auto-detect", first)
            self.assertIn("--auto-detect", reopen)
            self.assertEqual(helper, [str(prefix / "bin/lurker-helper"), "run"])
            report = json.loads((root / "go-product-result.json").read_text())
            self.assertEqual(Path(report["helper_fixture"]).parent, fixture)

    def test_both_layouts_verify_payload_and_refuse_changed_binaries(self):
        for installed, backend in itertools.product([False, True], ['gocryptfs', 'cryfs', 'cryptomator']):
            with self.subTest(installed=installed, backend=backend), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                hashes = {}
                engine = {'gocryptfs': 'gocryptfs', 'cryfs': 'cryfs', 'cryptomator': 'cryptomator/lurker-cryptomator'}[backend]
                for name in ['bin/lurker', 'bin/lurker-helper', 'libexec/lurker/backends/' + engine,
                             'libexec/lurker/backends/lurker-dragonfly-native']:
                    p = root / name
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(name.encode())
                    hashes[name] = hashlib.sha256(p.read_bytes()).hexdigest()
                links = {}
                if backend == 'cryptomator':
                    legal = 'libexec/lurker/backends/cryptomator/runtime/legal/'
                    original = root / (legal + 'java.base/LICENSE')
                    original.parent.mkdir(parents=True)
                    original.write_bytes(b'legal notice')
                    hashes[str(original.relative_to(root))] = hashlib.sha256(original.read_bytes()).hexdigest()
                    link = root / (legal + 'java.compiler/LICENSE')
                    link.parent.mkdir()
                    link.symlink_to('../java.base/LICENSE')
                    links[str(link.relative_to(root))] = '../java.base/LICENSE'
                if installed:
                    record = root / 'share/lurker/manifest.json'
                    value = {'source_commit': 'a' * 40,
                             'files': {**{name: {'sha256': h} for name, h in hashes.items()},
                                       **{name: {'symlink': target} for name, target in links.items()}}}
                else:
                    record = root / 'manifest.json'
                    value = {'source': 'a' * 40, 'sha256': hashes, 'symlinks': links}
                record.parent.mkdir(parents=True, exist_ok=True)
                record.write_text(json.dumps(value))
                with patch.object(product, 'controlled') as trusted:
                    observed = product.read_product(root, backend)
                    self.assertEqual(observed['source'], 'a' * 40)
                    self.assertEqual(observed['sha256'], hashes)
                    self.assertEqual(trusted.call_args_list[0].args, (record,))
                    if backend == 'cryptomator':
                        link.unlink()
                        link.symlink_to('../java.base/missing')
                        with self.assertRaisesRegex(RuntimeError, 'legal symlink differs'):
                            product.read_product(root, backend)
                        link.unlink()
                        link.symlink_to('../java.base/LICENSE')
                    (root / 'bin/lurker-helper').write_bytes(b'changed')
                    with self.assertRaisesRegex(RuntimeError, 'Installed product differs'):
                        product.read_product(root, backend)


if __name__ == '__main__':
    unittest.main()
