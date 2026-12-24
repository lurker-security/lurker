#!/usr/bin/env python3
"""Read-only preflight for manual cleanup. Stop new jobs before this check."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys


BASE = Path('/opt/srv/build/lurker' if sys.platform == 'darwin' else '/srv/build/lurker')


def mount_points():
    if sys.platform == 'linux':
        lines = Path('/proc/self/mountinfo').read_text().splitlines()
        targets = [line.split()[4] for line in lines]
    else:
        output = subprocess.check_output(['/sbin/mount'], text=True, env={'LC_ALL': 'C'}, timeout=15)
        targets = []
        for line in output.splitlines():
            match = re.fullmatch(r'.+? on (/.*?)(?: type \S+)? \(.*\)', line)
            if not match:
                raise ValueError('Unknown mount record')
            targets.append(match[1])
    if not targets:
        raise ValueError('No mount information')
    return [Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), target)) for target in targets]


def opened(directory, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f'Unexpected cleanup record {name}')
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    stream = os.fdopen(fd, 'rb')
    entry = os.fstat(fd)
    if not os.path.samestat(info, entry) or entry.st_nlink != 1:
        stream.close()
        raise ValueError(f'Unexpected cleanup record {name}')
    return stream


def record(directory, name):
    with opened(directory, name) as stream:
        data = stream.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError(f'Oversize cleanup record {name}')
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError(f'Invalid cleanup record {name}')
    return value, data


def check(base, mounts):
    """Refuse ambiguous records. Never follow links or descend into mounted data."""
    def fail(error):
        raise error

    if base.resolve(strict=True) != base or not base.is_dir():
        raise ValueError('The lab path changed')
    for target in mounts:
        if target.is_relative_to(base):
            raise ValueError(f'Mounted lab path {target}')
    for path in (base / 'protected', base / 'protected/lab', base / 'workspace'):
        if path.is_symlink() or path.exists() and not path.is_dir():
            raise ValueError(f'Unexpected lab entry at {path}')
    lab = base / 'protected/lab'
    active = lab / 'active'
    if os.path.lexists(active):
        raise ValueError(f'Host lock at {active}')
    work = base / 'workspace'
    if work.exists():
        home = Path(pwd.getpwuid(work.lstat().st_uid).pw_dir)
        if any(path.is_relative_to(home / '.lurker-test') for path in mounts):
            raise ValueError('Login FUSE test mount is active')

    cache = work / 'cache'
    build_caches = (cache / 'product-builds', cache / 'lurker/build-unix')
    pending, released = set(), set()
    for raw, dirs, files, descriptor in os.fwalk(base, onerror=fail, follow_symlinks=False):
        path = Path(raw)
        if 'build.lock' in dirs or 'build.lock' in files:
            raise ValueError(f'Build cache lock at {path}')
        if path == work:
            dirs[:] = [d for d in dirs if d not in {'source', 'tools', 'fixtures'}]
        if path.is_relative_to(cache) and path not in build_caches:
            # Check each platform's lock without scanning compiler outputs.
            dirs[:] = [d for d in dirs if any(root.is_relative_to(path / d) for root in build_caches)]
        if path == base:
            dirs[:] = [d for d in dirs if d in {'workspace', 'protected'}]
        if path == lab.parent:
            dirs[:] = [d for d in dirs if d == 'lab']
        locks = {'.collector.lock', 'guard'} if path.is_relative_to(lab) else {'.collector.lock'}
        for name in locks.intersection(files + dirs):
            with opened(descriptor, name) as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if any(name.startswith('.using-') for name in files + dirs):
            raise ValueError(f'Package claim at {path}')
        if path.parent.name == 'launch' and 'owner.json' in files:
            state = record(descriptor, 'state.json')[0] if 'state.json' in files else {}
            if state.get('status') == 'terminal':
                state = state['result']
            if not isinstance(state, dict) or state.get('lock_retained') is not False:
                pending.add((path.parent.parent, path.name))
        if path.parent.name == 'recovery' and path.parent.parent.parent.name == 'rounds':
            key = (path.parent.parent, path.name)
            pending.add(key)
            if 'released.json' in files and 'proof.json' in files:
                proof = record(descriptor, 'proof.json')[0]
                if (proof.get('schema') == 1 and proof.get('round') == key[0].name and proof.get('host') == key[1]
                        and re.fullmatch('[a-f0-9]{32}', str(proof.get('transaction')))
                        and re.fullmatch('[a-f0-9]{64}', str(proof.get('manifest_sha256')))
                        and record(descriptor, 'released.json')[0] == proof | {'released': True}):
                    released.add(key)
        if path.parent.name == 'cases' and 'resources.json' in files:
            grant, raw_grant = record(descriptor, 'resources.json')
            if grant.get('phase') != 'closed' or grant.get('pending'):
                proof = dict(sha256=hashlib.sha256(raw_grant).hexdigest(), released=True)
                if ('resources-released.json' not in files
                        or record(descriptor, 'resources-released.json')[0] != proof):
                    raise ValueError(f'Unreleased test resources at {path}')
        if path.is_relative_to(lab):
            if 'state.json' in files:
                state = record(descriptor, 'state.json')[0]
                if 'stage' in state:
                    settled = state['stage'] in ('restored', 'prepared') and state['pending'] is None
                else:
                    settled = state.get('status', state.get('state')) == 'retired' and state.get('pending_action') is None
                if not settled:
                    raise ValueError(f'Unfinished operation at {path}')
            elif path.name == 'journal' and 'claim.json' in files:
                record(descriptor, 'retired.json')
            if path.parent.name.endswith('-transactions') and 'install.intent.json' in files:
                restored = record(descriptor, 'restore.result.json')[0]
                if (restored.get('initial_restored') is not True or restored.get('exit') != 0
                        or restored.get('transaction') != path.name or restored.get('action') != 'restore'):
                    raise ValueError(f'Unrestored package at {path}')
    if pending - released:
        raise ValueError(f'Unreleased coordinator operation {sorted(pending - released)[0]}')


def main():
    try:
        if len(sys.argv) != 1 or os.geteuid() != 0:
            raise ValueError('Run as root without arguments to check all protected records')
        check(BASE, mount_points())
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as error:
        print(f'Keep {BASE}. {error}', file=sys.stderr)
        return 1
    print(f'No active lab lock, mount or pending recovery found under {BASE}.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
