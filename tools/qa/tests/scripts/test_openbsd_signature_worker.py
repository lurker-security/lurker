import hashlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / "cases/test-openbsd-package-signatures.py"
SPEC = importlib.util.spec_from_file_location("openbsd_signature_script", SCRIPT)
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class SignatureWorkerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def archive(self, path, line=b'@name lurker-1.20.3\n', control='+CONTENTS'):
        with tarfile.open(path, 'w:gz', format=tarfile.USTAR_FORMAT) as archive:
            info = tarfile.TarInfo(control)
            info.size = len(line)
            archive.addfile(info, io.BytesIO(line))
        return path

    def test_native_name_requires_a_safe_version_in_the_first_control(self):
        package = self.archive(self.root / 'lurker.tgz')
        self.assertEqual(NATIVE.native_package_name(package), 'lurker-1.20.3.tgz')
        for line in (b'@name lurker-../unsafe\n', b'@name unrelated-1.2.3\n', b'@name lurker-1.2.3',
                     b'@name lurker-1.2.3\r\n', b'@name lurker-' + b'1' * 100 + b'.2.3\n'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                NATIVE.native_package_name(self.archive(package, line))
        with self.assertRaises(ValueError):
            NATIVE.native_package_name(self.archive(package, control='+DESC'))

    def test_signing_requires_one_regular_output_matching_the_native_name(self):
        output = self.root / 'signed'
        output.mkdir()
        target = output / 'lurker-1.20.3.tgz'
        with self.assertRaises(NATIVE.SignatureMismatch):
            NATIVE.signed_artifact(output, target.name)
        self.archive(target, b'@name lurker-2.0.0\n')
        with self.assertRaises(NATIVE.SignatureMismatch):
            NATIVE.signed_artifact(output, target.name)
        self.archive(target)
        extra = self.archive(output / 'lurker.tgz')
        with self.assertRaises(NATIVE.SignatureMismatch):
            NATIVE.signed_artifact(output, target.name)
        extra.unlink()
        self.assertEqual(NATIVE.signed_artifact(output, target.name), target)
        target.unlink()
        target.symlink_to(self.archive(self.root / 'other.tgz'))
        with self.assertRaises(NATIVE.SignatureMismatch):
            NATIVE.signed_artifact(output, target.name)

    def test_one_native_basename_for_signing_dry_runs_tampering_and_verification(self):
        package = self.archive(self.root / 'lurker.tgz')
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        trust = self.root / 'isolated-signify'
        trust.mkdir(mode=0o700)
        original_stat = Path.stat
        checks, verifications = [], []

        def simulated_root(path, *args, **kwargs):
            info = original_stat(path, *args, **kwargs)
            if path == trust or path.parent == trust:
                return os.stat_result((*info[:4], 0, *info[5:]))
            return info

        def command(argv, **kwargs):
            code, out, err = 0, b'', b''
            if argv[:2] == ['/usr/bin/signify', '-G']:
                Path(argv[argv.index('-p') + 1]).write_bytes(b'disposable public fixture')
            elif argv[0] == '/usr/sbin/pkg_sign':
                source, = Path(argv[argv.index('-S') + 1]).iterdir()
                self.assertEqual(source.name, 'lurker-1.20.3.tgz')
                self.assertEqual(source.read_bytes(), package.read_bytes())
                target = Path(argv[argv.index('-o') + 1]) / source.name
                # Give the simulated signed archive a distinct gzip timestamp.
                data = bytearray(source.read_bytes())
                data[4] ^= 1
                target.write_bytes(data)
            elif argv == NATIVE.PACKAGE_LIST:
                out = b'same-package-inventory\n'
            elif argv[:-1] == NATIVE.PACKAGE_CHECK:
                target = Path(argv[-1])
                self.assertEqual(target.name, 'lurker-1.20.3.tgz')
                self.assertTrue(target.is_file())
                checks.append(target.parent.name)
                if len(checks) == 1:
                    self.assertEqual(list(trust.iterdir()), [])
                    public, = target.parents[1].glob('*.pub')
                    code, err = 1, os.fsencode(trust / public.name)
                elif target.parent.name == 'changed':
                    code = 1
            elif argv[:2] == ['/usr/bin/signify', '-Vz']:
                target = Path(argv[argv.index('-x') + 1])
                self.assertEqual(target.name, 'lurker-1.20.3.tgz')
                verifications.append(target.parent.name)
                if target.parent.name == 'changed':
                    self.assertNotEqual(target.read_bytes(), (target.parents[1] / 'signed' / target.name).read_bytes())
                    code, err = 4, b'signature mismatch'
            else:
                self.fail('Unexpected native command')
            return subprocess.CompletedProcess(argv, code, out, err)

        with (patch.object(NATIVE, 'TRUST', trust), patch.object(NATIVE.platform, 'system', return_value='OpenBSD'),
              patch.object(NATIVE.os, 'geteuid', return_value=0), patch.object(Path, 'stat', simulated_root),
              patch.object(Path, 'lstat', lambda path: simulated_root(path, follow_symlinks=False)),
              patch.object(NATIVE.subprocess, 'run', side_effect=command)):
            with self.assertRaisesRegex(ValueError, 'frozen assignment'):
                NATIVE.verify_package(package, self.root / 'invalid', '0' * 64)
            self.assertEqual(checks, [])
            result = NATIVE.worker_observation(package, digest)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'), result.get('problem'))
        self.assertEqual((result['package'], result['input_sha256']), ('lurker.tgz', digest))
        self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(), digest)
        self.assertEqual(checks, ['signed', 'signed', 'changed', 'signed'])
        self.assertEqual(verifications, ['signed', 'changed'])
        self.assertEqual(list(trust.iterdir()), [])

    def test_failed_native_check_preserves_command_prefix_and_cleanup(self):
        def failure(package, output, expected):
            output.mkdir()
            (output / "modified.exit").write_text("0\n")
            (output / "trust-removed").touch()
            raise NATIVE.SignatureMismatch("modified package was accepted")

        with patch.object(NATIVE, "verify_package", side_effect=failure):
            result = NATIVE.worker_observation(Path("example.tgz"))
        self.assertEqual(result["commands"], {"modified.exit": "0\n"})
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "clean"))

    def test_unconfirmed_trust_removal_is_never_clean(self):
        with patch.object(NATIVE, "verify_package", side_effect=OSError("trust entry changed")):
            result = NATIVE.worker_observation(Path("example.tgz"))
        self.assertEqual((result["status"], result["cleanup"]), ("ERROR", "unknown"))
