"""Verify the installed DragonFly package before executing its helpers."""

import hashlib
import json
import os
from pathlib import Path
import stat


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def controlled(path):
    for item in [path, *path.parents]:
        metadata = item.lstat()
        if metadata.st_uid or metadata.st_mode & 0o022 or stat.S_ISLNK(metadata.st_mode):
            raise RuntimeError('Candidate path is not administrator controlled: ' + str(item))


def read_installed(prefix, backend='gocryptfs'):
    record = prefix / 'share/lurker/manifest.json'
    controlled(record)
    staged = json.loads(record.read_text())
    manifest = {'source': staged['source_commit'], 'package_manifest': str(record),
                'sha256': {name: entry['sha256'] for name, entry in staged['files'].items() if 'sha256' in entry},
                'symlinks': {name: entry['symlink'] for name, entry in staged['files'].items() if 'symlink' in entry}}
    return verify_payload(prefix, manifest, backend)


def verify_payload(prefix, manifest, backend):
    engine = 'cryptomator/lurker-cryptomator' if backend == 'cryptomator' else backend
    required = {'bin/lurker', 'bin/lurker-helper', 'libexec/lurker/backends/' + engine,
                'libexec/lurker/backends/lurker-dragonfly-native'}
    if not required <= manifest['sha256'].keys():
        raise RuntimeError('Product manifest misses the selected CLI/helper/native payload')
    for name, expected in manifest['sha256'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise RuntimeError('Product manifest path escapes its prefix')
        controlled(prefix / name)
        if sha(prefix / name) != expected:
            raise RuntimeError('Installed product differs: ' + name)
    for name, expected in manifest.get('symlinks', {}).items():
        if not name.startswith('libexec/lurker/backends/cryptomator/runtime/legal/') or '..' in Path(name).parts:
            raise RuntimeError('Unexpected product symlink: ' + name)
        path = prefix / name
        controlled(path.parent)
        if not path.is_symlink() or path.lstat().st_uid != prefix.stat().st_uid or os.readlink(path) != expected:
            raise RuntimeError('Installed legal symlink differs: ' + name)
        target = path.resolve(strict=True)
        if not target.is_relative_to(prefix) or str(target.relative_to(prefix)) not in manifest['sha256']:
            raise RuntimeError('Legal symlink does not resolve to a verified payload file')
    return manifest
