#!/usr/bin/env python3
"""Verify an installed directory backend during a bounded Linux device I/O error."""

import argparse
from contextlib import closing
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile


BYTES = 64 * 1024**2
SECTORS = BYTES // 512
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
SCRIPT = Path(__file__).resolve()
BACKENDS = ('gocryptfs', 'cryfs', 'cryptomator')
BASELINE = b'Committed before the device I/O error.\n'
AFTER = b'Committed after normal recovery.\n'


def load_sibling(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPT.with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise ValueError(message)


def native(name, *args, **options):
    path = shutil.which(name, path=ENV['PATH'])
    require(path, 'Missing native command: ' + name)
    return subprocess.run([path, *map(str, args)], env=ENV, capture_output=True, timeout=60, **options)


def image_identity(path):
    entry = path.lstat()
    require(stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and entry.st_nlink == 1
            and stat.S_IMODE(entry.st_mode) == 0o600 and entry.st_size == BYTES, 'Private backing image changed')
    return entry.st_dev, entry.st_ino


class Backing:
    def __init__(self, root):
        self.root, self.image = root, root / 'backing.img'
        self.mount = root / 'backing'
        self.loop = None
        self.name = 'lurker-io-' + root.name.rsplit('-', 1)[-1]
        self.mapped = Path('/dev/mapper', self.name)
        self.error_table = f'0 {SECTORS} error'

    def admit_loop(self):
        require(self.loop.is_block_device() and image_identity(self.image) == self.original
                and self.loop.stat().st_rdev == self.loop_rdev
                and self.loop_source.read_text().strip() == str(self.image), 'Loop source differs from the assigned image')

    def table(self, expected):
        self.admit_loop()
        require(self.mapped.is_block_device() and self.mapped.stat().st_rdev == self.mapper_rdev
                and native('dmsetup', 'table', self.name, check=True).stdout.decode().strip() == expected,
                'Device mapper differs from the assigned fixture')

    def prepare(self):
        with self.image.open('xb') as image:
            os.fchmod(image.fileno(), 0o600)
            image.truncate(BYTES)
        self.original = image_identity(self.image)
        loop = native('losetup', '--find', '--show', '--nooverlap', self.image, check=True).stdout.decode().strip()
        require(re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]*)', loop), 'Native loop allocation returned an invalid path')
        self.loop = Path(loop)
        self.loop_rdev = self.loop.stat().st_rdev
        self.loop_source = Path('/sys/class/block', self.loop.name, 'loop/backing_file')
        self.admit_loop()
        source = f'{os.major(self.loop_rdev)}:{os.minor(self.loop_rdev)}'
        self.linear = f'0 {SECTORS} linear {source} 0'
        require(not os.path.lexists(self.mapped), 'Private mapper name already exists')
        native('dmsetup', 'create', self.name, '--table', self.linear, check=True)
        self.mapper_rdev = self.mapped.stat().st_rdev
        self.table(self.linear)
        native('mkfs.ext4', '-q', '-F', self.mapped, check=True)
        self.mount.mkdir(mode=0o700)
        self.reopen()

    def mounted(self):
        device = f'{os.major(self.mapper_rdev)}:{os.minor(self.mapper_rdev)}'
        rows = [line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines()]
        selected = [row for row in rows if row[4] == str(self.mount)]
        require(len(selected) == 1 and selected[0][2:4] == [device, '/']
                and selected[0][selected[0].index('-') + 1] == 'ext4'
                and {'nosuid', 'nodev', 'noexec'} <= set(selected[0][5].split(',')), 'Backing mount differs from the original mapper')
        return selected[0]

    def reopen(self):
        self.table(self.linear)
        require(not os.path.ismount(self.mount), 'Backing target already has a mount')
        native('mount', '-t', 'ext4', '-o', 'nosuid,nodev,noexec,sync', self.mapped, self.mount, check=True)
        require('rw' in self.mounted()[5].split(','), 'Backing mount is not writable')

    def close(self):
        self.table(self.linear)
        self.mounted()
        native('umount', self.mount, check=True)
        require(not os.path.ismount(self.mount), 'Backing mount remained after normal close')

    def switch(self, current, replacement):
        self.table(current)
        native('dmsetup', 'suspend', '--noflush', '--nolockfs', self.name, check=True)
        try:
            native('dmsetup', 'load', self.name, '--table', replacement, check=True)
        finally:
            native('dmsetup', 'resume', self.name, check=True)
        self.table(replacement)

    def release(self):
        self.table(self.linear)
        require(not os.path.ismount(self.mount), 'Mounted backing must close before device release')
        native('dmsetup', 'remove', self.name, check=True)
        self.admit_loop()
        native('losetup', '--detach', self.loop, check=True)
        require(not os.path.lexists(self.mapped) and not self.loop_source.exists(), 'Private devices remained attached')


def worker(phase, binary, backend, source, target):
    require(os.getuid() != 0 and os.getuid() == os.geteuid(), 'The directory engine requires a login user')
    if phase == 'create':
        workspace = load_sibling('lab_paths').workspace()
        job = Path(target).parent
        require(job.parent == workspace and re.fullmatch('lurker-folder-io-error-[a-z0-9_]{8}', job.name),
                'Unexpected fault test directory')
        for path in (job, job / 'vault-open', job / 'home', job / 'tmp'):
            path.mkdir(mode=0o700)
    secret = sys.stdin.read(100)
    require(16 <= len(secret) < 100, 'Missing private test credential')
    terminal = load_sibling('test-folder-backends').terminal
    if phase in {'create', 'open', 'close'}:
        command = {'create': 'create', 'open': 'mount', 'close': 'unmount'}[phase]
        operands = [source, target] if phase == 'open' else [source]
        prompts = {'create': [secret, secret], 'open': [secret], 'close': []}[phase]
        terminal([binary, command, '--method', backend, *operands], prompts)
        return {}
    target = Path(target)
    require(os.path.ismount(target), 'Payload operation requires its original open vault')
    if phase == 'fault':
        operation = 'open'
        try:
            with (target / 'fault-attempt').open('xb', buffering=0) as stream:
                operation = 'write'
                stream.write(b'Write attempted during the I/O error.\n')
                operation = 'fsync'
                os.fsync(stream.fileno())
                operation = 'close'
        except OSError as error:
            return {'operation': operation, 'errno': error.errno}
        return {'operation': operation, 'errno': None}
    if phase == 'baseline':
        with (target / 'committed').open('xb') as stream:
            stream.write(BASELINE)
            stream.flush()
            os.fsync(stream.fileno())
        with closing(sqlite3.connect(target / 'committed.sqlite')) as database:
            require(database.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',), 'SQLite WAL is unavailable')
            database.execute('PRAGMA synchronous=FULL')
            database.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, payload BLOB)')
            database.execute('INSERT INTO records VALUES (1, ?)', (BASELINE,))
            database.commit()
        return {}
    if phase == 'verify':
        require((target / 'after').read_bytes() == AFTER, 'The new file changed after reopen')
        return {'resumed_sha256': hashlib.sha256(AFTER).hexdigest()}
    require(phase == 'recover', 'Unknown mounted payload phase')
    content = (target / 'committed').read_bytes()
    with closing(sqlite3.connect((target / 'committed.sqlite').as_uri() + '?mode=rw', uri=True)) as database:
        require(database.execute('PRAGMA integrity_check').fetchone() == ('ok',), 'SQLite integrity check failed')
        require(database.execute('SELECT id, payload FROM records').fetchall() == [(1, BASELINE)], 'Committed SQLite row changed')
    require(content == BASELINE, 'Committed file changed')
    with (target / 'after').open('xb') as stream:
        stream.write(AFTER)
        stream.flush()
        os.fsync(stream.fileno())
    return {'committed_sha256': hashlib.sha256(content).hexdigest(), 'sqlite_integrity': 'ok'}


def campaign(binary, backend, commit, account, *, json_output=False):
    package = load_sibling('test-linux-package')
    manifest = package.verified_package(Path(binary).parent.parent, commit)
    require(backend in manifest['selected_backends'], 'Installed package does not contain the requested backend')
    paths = load_sibling('lab_paths')
    parent = paths.protected()
    space = os.statvfs(parent)
    available = space.f_bavail * space.f_frsize
    require(available >= BYTES, f'{parent} needs {BYTES} available bytes. It has {available}.')
    root = Path(tempfile.mkdtemp(prefix='lurker-folder-io-error-', dir=parent))
    root.chmod(0o711)
    if not json_output:
        print(str(root), flush=True)
    backing = Backing(root)
    # Root owns the mapper and image. Only the unprivileged worker writes in the workspace.
    job = paths.BASE / 'workspace/test' / root.name
    data, target, home = backing.mount / 'data', job / 'vault-open', job / 'home'
    source = data / 'vault'
    secret = secrets.token_urlsafe(32)
    result = {'schema': 1, 'status': 'failed', 'backend': backend, 'source_commit': commit,
              'cli_sha256': package.digest(Path(binary)), 'bytes': BYTES, 'cleanup': 'retained'}

    def invoke(phase):
        argv = [sys.executable, '-I', '-B', str(SCRIPT), 'worker', phase, binary, backend, str(source), str(target)]
        process = subprocess.run(argv, user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                                 env=ENV | {'HOME': str(home), 'TMPDIR': str(job / 'tmp')}, input=secret, text=True,
                                 capture_output=True, timeout=160)
        require(process.returncode == 0, (phase + ': ' + process.stderr).replace(secret, '<redacted>')[-1500:])
        return json.loads(process.stdout)

    try:
        backing.prepare()
        data.mkdir(mode=0o700)
        os.chown(data, account.pw_uid, account.pw_gid)
        invoke('create')
        invoke('open')
        invoke('baseline')
        backing.mounted()
        backing.switch(backing.linear, backing.error_table)
        try:
            probe = native('dd', 'if=' + str(backing.mapped), 'of=/dev/null', 'bs=512', 'count=1', 'iflag=direct', 'status=none')
            result['device_errno_observed'] = bool(probe.returncode and b'Input/output error' in probe.stderr)
            require(result['device_errno_observed'], 'The original device did not report an I/O error')
            result['fault'] = invoke('fault')
        finally:
            backing.switch(backing.error_table, backing.linear)
        invoke('close')
        backing.close()
        backing.reopen()
        invoke('open')
        result['recovery'] = invoke('recover')
        invoke('close')
        invoke('open')
        result['recovery'].update(invoke('verify'))
        invoke('close')
        backing.close()
        backing.release()
        result['cleanup'] = 'clean'
        require(result['fault']['errno'] == errno.EIO, 'The directory backend did not report EIO')
        require(package.verified_package(Path(binary).parent.parent, commit) == manifest, 'Installed package changed')
        result['status'] = 'passed'
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        result['problem'] = str(error).replace(secret, '<redacted>')[:2000]
    result.update(fixture=str(root), job=str(job))
    if json_output:
        # The executor stores this observation with the host evidence.
        print(json.dumps(result), flush=True)
    else:
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        evidence = paths.workspace('results') / root.name
        evidence.mkdir(mode=0o700)
        with (evidence / 'result.json').open('x') as report:
            json.dump(result, report, indent=2)
            report.write('\n')
        print(evidence / 'result.json', flush=True)
    return 0 if result['status'] == 'passed' else 1


def main():
    if len(sys.argv) == 7 and sys.argv[1] == 'worker':
        print(json.dumps(worker(*sys.argv[2:])))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true', required=True)
    parser.add_argument('--json-output', action='store_true', help='Print the result with its fixture path')
    parser.add_argument('--login', required=True)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--backend', choices=BACKENDS, required=True)
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0 or not re.fullmatch(r'[a-f0-9]{40}', args.commit):
        parser.error('Supply a full product revision and run as root on a disposable Linux host')
    try:
        account = pwd.getpwnam(args.login)
        binary = args.binary.resolve(strict=True)
        require(account.pw_uid > 0 and binary.name == 'lurker' and binary.parent.name == 'bin',
                'Supply an ordinary account and a verified package CLI')
        require(args.binary == binary and all(path.stat().st_uid == 0 and not path.stat().st_mode & 0o022
                                              for path in (binary, *binary.parents)), 'Installed CLI is outside its protected path')
        os.umask(0o077)
        return campaign(str(binary), args.backend, args.commit, account, json_output=args.json_output)
    except (OSError, KeyError, ValueError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    raise SystemExit(main())
