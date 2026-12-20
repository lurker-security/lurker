#!/usr/bin/env python3
"""Check native package-signature enforcement on an assigned OpenBSD guest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile


TRUST = Path('/etc/signify')
ENVIRONMENT = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'PKG_PATH': '/nonexistent'}
PACKAGE_CHECK = ['/usr/sbin/pkg_add', '-n', '-I', '-x', '-v']
PACKAGE_LIST = ['/usr/sbin/pkg_info', '-q', '-a']


class SignatureMismatch(ValueError):
    """A native signature or package inventory assertion failed."""


def verify_package(package, output):
    if platform.system() != 'OpenBSD' or os.geteuid() != 0:
        raise ValueError('Run the native signature test as root on the assigned OpenBSD guest')
    if TRUST.resolve(strict=True) != TRUST or TRUST.stat().st_uid != 0 or TRUST.stat().st_mode & 0o022:
        raise ValueError('The native OpenBSD trust directory is not administrator-controlled')
    output.mkdir(mode=0o700)
    exits = {}

    def command(label, argv, *, expected=0, diagnostic=None):
        outcome = subprocess.run(argv, env=ENVIRONMENT, stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=180, check=False)
        (output / (label + '.stdout')).write_bytes(outcome.stdout)
        (output / (label + '.stderr')).write_bytes(outcome.stderr)
        (output / (label + '.exit')).write_text(str(outcome.returncode) + '\n')
        exits[label] = outcome.returncode
        if outcome.returncode != expected or diagnostic is not None and diagnostic not in outcome.stderr:
            raise SignatureMismatch(f'Unexpected native signature result: {label}')
        return outcome.stdout

    scratch = Path("/tmp/lurker")
    scratch.mkdir(mode=0o1700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid not in (0, os.geteuid()) or not scratch.stat().st_mode & 0o1000:
        raise ValueError("Unsafe temporary directory")
    with tempfile.TemporaryDirectory(prefix='lurker-qa-sign-', dir=scratch) as directory:
        work = Path(directory)
        inputs = work / 'inputs'
        inputs.mkdir(mode=0o700)
        copy_artifacts = runpy.run_path(str(Path(__file__).with_name('test-release-signatures.py')))['copy_artifacts']
        inventory = copy_artifacts([package], inputs)
        signed_dir = work / 'signed'
        signed_dir.mkdir(mode=0o700)
        name = 'lurker-qa-' + secrets.token_hex(6) + '-pkg'
        public, private = work / (name + '.pub'), work / (name + '.sec')
        enrolled = TRUST / public.name
        command('key', ['/usr/bin/signify', '-G', '-n', '-p', str(public), '-s', str(private)])
        command('sign', ['/usr/sbin/pkg_sign', '-o', str(signed_dir), '-s', 'signify2', '-s', str(private),
                         str(inputs / package.name)])
        signed = signed_dir / package.name
        baseline = command('packages-before', PACKAGE_LIST)
        if os.path.lexists(enrolled):
            raise ValueError('The disposable signer is already enrolled')
        command('untrusted', [*PACKAGE_CHECK, str(signed)], expected=1, diagnostic=os.fsencode(enrolled))

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        key_bytes = public.read_bytes()
        with os.fdopen(os.open(enrolled, flags, 0o644), 'wb') as stream:
            original = os.fstat(stream.fileno())
            complete = False
            try:
                stream.write(key_bytes)
                stream.flush()
                complete = True
                command('trusted', [*PACKAGE_CHECK, str(signed)])
                changed_dir = work / 'changed'
                changed_dir.mkdir(mode=0o700)
                changed = changed_dir / package.name
                shutil.copyfile(signed, changed)
                with changed.open('r+b') as file:
                    position = file.seek(-12, os.SEEK_END)
                    data = file.read(1)
                    file.seek(position)
                    file.write(bytes([data[0] ^ 1]))
                command('modified', [*PACKAGE_CHECK, str(changed)], expected=1)
                verifier = ['/usr/bin/signify', '-Vz', '-p', str(enrolled)]
                command('intact-signature', [*verifier, '-x', str(signed), '-m', str(work / 'intact.gz')])
                command('modified-signature', [*verifier, '-x', str(changed), '-m', str(work / 'modified.gz')],
                        expected=4, diagnostic=b'signature mismatch')
                command('trusted-original', [*PACKAGE_CHECK, str(signed)])
                if command('packages-after', PACKAGE_LIST) != baseline:
                    raise SignatureMismatch('The native package database changed during signature verification')
                with signed.open('rb') as signed_bytes:
                    digest = hashlib.file_digest(signed_bytes, 'sha256').hexdigest()
            finally:
                current = enrolled.lstat()
                if ((current.st_dev, current.st_ino, current.st_uid) != (original.st_dev, original.st_ino, 0)
                        or complete and enrolled.read_bytes() != key_bytes):
                    raise ValueError('The disposable trust entry changed before removal')
                enrolled.unlink()
                if os.path.lexists(enrolled):
                    raise ValueError('The temporary signer is still enrolled')
                (output / 'trust-removed').write_bytes(b'confirmed\n')
    return {'status': 'PASS', 'package': package.name, 'input_sha256': inventory[package.name],
            'signed_sha256': digest, 'exits': exits, 'cleanup': 'clean',
            'package_list_sha256': hashlib.sha256(baseline).hexdigest()}


def worker_observation(package):
    # Keep administrator-owned diagnostics private. The case log receives the
    # command results, including a failing prefix, before the scratch area closes.
    scratch = Path("/tmp/lurker")
    scratch.mkdir(mode=0o1700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid not in (0, os.geteuid()) or not scratch.stat().st_mode & 0o1000:
        raise ValueError("Unsafe temporary directory")
    with tempfile.TemporaryDirectory(prefix='lurker-signature-output-', dir=scratch) as temporary:
        output = Path(temporary) / 'checks'
        try:
            result = verify_package(package, output)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            result = {'status': 'FAIL' if isinstance(error, SignatureMismatch) else 'ERROR', 'problem': str(error),
                      'cleanup': 'clean' if (output / 'trust-removed').exists() else 'unknown'}
        result['commands'] = {path.name: path.read_text(errors='replace') for path in sorted(output.glob('*.*'))
                              if path.suffix in ('.stdout', '.stderr', '.exit')}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true', help='Confirm the assigned OpenBSD guest is disposable')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path, help='New directory for native observations')
    mode.add_argument('--worker', action='store_true', help='Return the command evidence on standard output')
    parser.add_argument('package', type=Path, help='Verified original native package')
    args = parser.parse_args()
    if not args.disposable or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]*\.tgz', args.package.name) is None:
        parser.error('Use a disposable OpenBSD guest and supply a native .tgz package')
    if args.worker:
        result = worker_observation(args.package)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] == 'PASS' else 1
    try:
        result = verify_package(args.package, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')
    packet = json.dumps(result, sort_keys=True) + '\n'
    (args.output / 'result.json').write_text(packet, encoding='utf-8')
    sys.stdout.write(packet)


if __name__ == '__main__':
    raise SystemExit(main())
