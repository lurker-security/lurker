#!/usr/bin/env python3
"""Verify release artifacts with an isolated, disposable signing identity."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


RELEASE_TOOL = Path(__file__).with_name('release-signatures.py')


def file_identity(info):
    return info[:7], info.st_mtime_ns, info.st_ctime_ns


def copy_artifacts(paths, release):
    open_regular = runpy.run_path(str(RELEASE_TOOL))['open_regular']
    inventory = {}
    for path in paths:
        with open_regular(path) as source, (release / path.name).open('xb') as copy:
            before = file_identity(os.fstat(source.fileno()))
            shutil.copyfileobj(source, copy)
            if file_identity(os.fstat(source.fileno())) != before or file_identity(path.lstat()) != before:
                raise ValueError(f'Artifact changed during the copy: {path.name}')
        with (release / path.name).open('rb') as copy:
            inventory[path.name] = hashlib.file_digest(copy, 'sha256').hexdigest()
    return inventory


def campaign(paths, selected, output):
    output.mkdir(mode=0o700)
    release = output / 'release'
    release.mkdir(mode=0o700)
    inventory = copy_artifacts(paths, release)
    manifest = ''.join(f'{digest}  {name}\n' for name, digest in sorted(inventory.items())).encode('ascii')
    (release / 'SHA256SUMS').write_bytes(manifest)
    downloaded = output / 'one-artifact'
    downloaded.mkdir(mode=0o700)
    tool = [sys.executable, '-I', '-S', '-B', str(RELEASE_TOOL)]
    results = {}

    scratch = Path("/tmp/lurker")
    scratch.mkdir(mode=0o1700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid not in (0, os.geteuid()) or not scratch.stat().st_mode & 0o1000:
        raise ValueError("Unsafe temporary directory")
    with tempfile.TemporaryDirectory(prefix='lurker-signing-', dir=scratch) as home:
        env = {**os.environ, 'GNUPGHOME': home, 'LC_ALL': 'C'}
        gpg = ['gpg', '--no-options', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '']

        def key(*args):
            return subprocess.run([*gpg, *args], env=env, capture_output=True, check=True, timeout=45).stdout

        def verify(label, directory, expected, *, artifact=None, refusal=None):
            command = [*tool, 'verify', str(directory), '--signer', signer, '--keyring', str(ring)]
            if artifact is not None:
                command.extend(('--artifact', artifact))
            result = subprocess.run(command, env=env, capture_output=True, timeout=90)
            (output / (label + '.stdout')).write_bytes(result.stdout)
            (output / (label + '.stderr')).write_bytes(result.stderr)
            (output / (label + '.exit')).write_text(str(result.returncode) + '\n')
            results[label] = result.returncode
            if refusal is not None:
                valid = result.returncode == 1 and refusal in result.stderr
            else:
                valid = result.returncode == 0 and json.loads(result.stdout)['artifacts'] == expected
            if not valid:
                raise ValueError(f'Unexpected release verification result: {label}')

        try:
            key('--quick-gen-key', 'Lurker disposable signing fixture <release@example.invalid>', 'ed25519', 'sign', '1d')
            signer, = [line.split(':')[9] for line in key('--with-colons', '--list-keys').decode('ascii').splitlines()
                       if line.startswith('fpr:')]
            ring = output / 'publisher.gpg'
            ring.write_bytes(key('--export', signer))
            signed = subprocess.run([*tool, 'sign', str(release), '--signer', signer], env=env,
                                    capture_output=True, timeout=90)
            (output / 'sign.stdout').write_bytes(signed.stdout)
            (output / 'sign.stderr').write_bytes(signed.stderr)
            (output / 'sign.exit').write_text(str(signed.returncode) + '\n')
            if signed.returncode != 0:
                raise ValueError('The disposable signer could not sign the release inventory')
            verify('inventory', release, inventory)

            for name in ('SHA256SUMS', 'SHA256SUMS.sig', selected):
                shutil.copyfile(release / name, downloaded / name)
            verify('one-artifact', downloaded, {selected: inventory[selected]}, artifact=selected)
            with (downloaded / selected).open('ab') as stream:
                stream.write(b'Altered disposable artifact copy\n')
            verify('altered-artifact', downloaded, None, artifact=selected, refusal=b'Artifact checksum differs')
            shutil.copyfile(release / selected, downloaded / selected)
            with (downloaded / 'SHA256SUMS').open('ab') as stream:
                stream.write(b'\n')
            verify('altered-inventory', downloaded, None, artifact=selected, refusal=b'BAD signature')
            verify('original-reverified', release, inventory)
        finally:
            cleanup = subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True, timeout=15)
            (output / 'cleanup.exit').write_text(str(cleanup.returncode) + '\n')
            (output / 'cleanup.stderr').write_bytes(cleanup.stderr)
    cleanup.check_returncode()
    return {'status': 'PASS', 'signer': signer, 'artifacts': inventory, 'exits': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New directory for copies and observations')
    parser.add_argument('--artifact', required=True, help='Name of the single artifact to verify separately')
    parser.add_argument('inputs', type=Path, nargs='+', help='Original release artifacts')
    args = parser.parse_args()
    names = [path.name for path in args.inputs]
    if (len(names) < 2 or len(set(names)) != len(names) or args.artifact not in names
            or any(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]*', name) is None
                   or name in {'SHA256SUMS', 'SHA256SUMS.sig'} for name in names)):
        parser.error('Supply at least two artifacts with unique release names and select one of them')
    try:
        result = campaign(args.inputs, args.artifact, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')
    packet = json.dumps(result, sort_keys=True) + '\n'
    (args.output / 'result.json').write_text(packet, encoding='utf-8')
    sys.stdout.write(packet)


if __name__ == '__main__':
    main()
