"""Verify the failed L02 operation and close only its original login session."""

import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, private_cleanup_source
from lurker_lab.suites.interfaces.product_errors import valid_terms
from . import linux_cross_mode_control as control
from .linux_cross_mode_control import CrossMode, mounts, mount_at, prove_login_backing
from .linux_cross_mode import cross_mode_recipe
from .fuse_mounts import assigned_parent, home_parent, parent_identity
from lurker_lab.suites.schema import digest


def private_bytes(path, limit):
    if path.resolve(strict=True) != path:
        raise ValueError('A private run path changed.')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > limit):
            raise ValueError('The private run file changed.')
        return stream.read(limit + 1)


def login_failure(steps, record):
    actions = ['installed-artifact-match', *control.STEPS[:4]]
    if steps == [(name, 'PASS' if i < 2 else 'FAIL') for i, name in enumerate(actions[:3])]:
        expected = dict(facts={actions[1]: True, actions[2]: False}, ownership={}, race={}, cleanup_allowed=False)
        failure = record.get('failed_open')
        if (isinstance(failure, dict) and type(failure.get('exit')) is int and failure['exit'] != 0
                and valid_terms(failure.get('error_terms'))):
            expected['failed_open'] = dict(mode='unprivileged', exit=failure['exit'], error_terms=failure['error_terms'])
        if record == expected:
            return None
    elif steps == [(name, 'PASS' if i < 4 else 'FAIL') for i, name in enumerate(actions)]:
        history = record['ownership']
        ref = history['payload-3']['identity']
        if (record['facts'] == {name: name != actions[-1] for name in actions[1:]}
                and record['race'] == {} and record['cleanup_allowed'] is False
                and set(history) == {'payload-1', 'payload-2', 'payload-3'}
                and [history[name]['mode'] for name in sorted(history)] == ['unprivileged', 'privileged', 'unprivileged']
                and len(ref) == 4 and all(type(n) is int and n > 0 for n in ref)
                and history['payload-1']['identity'][2:] == ref[2:]
                and len(history['payload-2']['identity']) == 2
                and history['payload-2']['identity'][1][-1:] == [ref[3]]):
            return ref
    raise ValueError('The login mount observations differ.')


def cross_mode_inputs(target, case, job, evidence, package):
    host = target.owner['host_id']
    command = evidence('L02', 'native-cross-mode-command')
    argv = command['argv']
    log = 'logs/' + job.name + '-native-cross-mode.txt'
    binary = '/usr/lib/lurker/bin/lurker'
    python = evidence('B05', 'package-prepare-command')['argv'][2]
    if (not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python) or case['key'] != cross_mode_recipe(host)['key']
            or case['steps'][-1]['log'] != log
            or command['exit'] != 0 or command['status'] != 'completed' or command['retained'] is not False
            or command['log'] != str(job / 'native-cross-mode/observed.log')
            or argv[-5:] != [binary, target.identity.sudo, argv[-3], str(job / 'payload'), str(job / 'tmp')]
            or argv[-3] not in ('/usr/bin/losetup', '/usr/sbin/losetup', '/sbin/losetup')
            or evidence('L02', 'retained-resources')['resources'] != [
                dict(kind='cross-mode-fixture', operation=str(job), reason='protocol')]
            or evidence('L02', 'cross-mode-cleanup') != dict(clean=False, problem='cross-mode-resources-unverified')):
        raise ValueError('The original login mount failure differs.')
    reference = login_failure([(s['id'], s['status']) for s in case['steps']], target.bundle.json(log))
    return python, dict(action='close-login', job=str(job), uid=target.identity.uid, binary=binary, reference=reference,
                        sha256=digest(package['files'][binary[1:]]['sha256']), sudo=target.identity.sudo,
                        losetup=argv[-3], test_in_home=target.test_in_home)


def close_login(request):
    """Use the normal CLI close only on the original, private VeraCrypt session."""
    from types import SimpleNamespace
    job, uid = Path(request['job']), os.getuid()
    binary = Path(request['binary'])
    if (uid == 0 or uid != os.geteuid() or uid != request['uid'] or job.resolve(strict=True) != job
            or binary.resolve(strict=True) != binary or binary.stat().st_uid != 0 or binary.stat().st_mode & 0o022
            or not binary.is_file() or hashlib.sha256(binary.read_bytes()).hexdigest() != request['sha256']):
        raise ValueError('The original login or installed CLI changed.')
    case = CrossMode(str(binary), request['sudo'], request['losetup'], job / 'payload', job / 'tmp')
    expected = {'key.bin', 'volume.hc', 'privileged'}
    if request.get('test_in_home'):
        grant = json.loads(private_bytes(job / 'resources.json', 65536))
        if 'home_mount' not in grant:
            raise ValueError('Missing login mount grant.')
        case.mounts['unprivileged'] = assigned_parent(job, grant) / 'unprivileged'
    else:
        expected.add('unprivileged')
    login = {name: os.environ[name] for name in ('USER', 'LOGNAME') if name in os.environ}
    os.environ.clear()
    os.environ.update(login, PATH='/usr/bin:/usr/sbin:/bin:/sbin', HOME=str(job / 'home'), TMPDIR=str(case.runtime))
    for path in (job, case.directory, case.runtime, job / 'home', case.mounts['privileged']):
        info = path.lstat()
        if info.st_mode != 0o40700 or info.st_uid != uid:
            raise ValueError('The original case directory changed.')
    if set(os.listdir(case.directory)) != expected:
        raise ValueError('The private fixture contains another entry.')
    for path, size in ((case.key, 32), (case.source, 512 * 1024**2)):
        info = path.lstat()
        if info.st_mode != 0o100600 or info.st_uid != uid or info.st_nlink != 1 or info.st_size != size:
            raise ValueError('The original private files changed.')
    info = case.source.lstat()
    case.claim = info.st_dev, info.st_ino

    def release(identity):
        clean = cleanup_private_trees(SimpleNamespace(work=job, retained=[]), names=('payload',))
        return dict(clean=clean['clean'], mount_id=identity[0], raw_mount_id=identity[1], inode=identity[3])

    if request.get('reference') is not None:
        identity = tuple(request['reference'])
        if not case.finish_login_close(identity):
            raise ValueError('The remaining raw mount is unresolved.')
        return release(identity)
    sessions = case.login_sessions()
    if len(sessions) != 1 or sessions[0].resolve(strict=True) != sessions[0]:
        raise ValueError('One native session is required.')
    record = sessions[0].lstat()
    if record.st_mode != 0o100600 or record.st_uid != uid or record.st_nlink != 1 or record.st_size > 65536:
        raise ValueError('The private session file changed.')
    target = case.mounts['unprivileged']
    raw = sessions[0].parent / 'raw/.veracrypt_aux_mnt1'
    roots = (job, sessions[0].parent, target)

    def owned_mounts():
        return [(path, row) for path, row in mounts() if any(path.is_relative_to(root) for root in roots)]

    active = owned_mounts()
    if len(active) != 2 or {path for path, row in active} != {target, raw}:
        raise ValueError('The original two mounts changed.')
    session = json.loads(sessions[0].read_bytes())
    if (session['owner_uid'] != uid or session['provider'] != 'veracrypt4'
            or mount_at(raw)[2] != 'fuse.veracrypt' or mount_at(target)[2] != 'fuse.lurker-fs'):
        raise ValueError('The login owner or provider changed.')
    identity = prove_login_backing(case.source, case.claim, target, mount_at(target), sessions,
                                   case.loop_records(), filesystem='ext4')
    if (case.identify('unprivileged') != identity or not case.close('unprivileged') or owned_mounts()
            or case.source.lstat()[:7] != info[:7] or not case.closed()):
        raise ValueError('The native session is unresolved.')
    return release(identity)


def recovery_program():
    from lurker_lab.common.records import bounded_regular_file, load_json, reject_constant, unique_object

    functions = (bounded_regular_file, unique_object, reject_constant, load_json, control.runtime_root,
                 control.userspace_directory, control.volume_sessions, mounts, mount_at, prove_login_backing,
                 CrossMode, private_bytes, home_parent, parent_identity, assigned_parent, close_login)
    return '\n'.join(['import hashlib, json, pwd, re, subprocess, sys', f'PAYLOAD = {control.PAYLOAD!r}', private_cleanup_source(),
                      *map(inspect.getsource, functions),
                      'print(json.dumps(close_login(json.load(sys.stdin))))'])
