"""Protect a verified Mac app input without changing an existing installation."""

import inspect

from .macos_fixed import BASE_SOURCE


def prepare_mac(data):
    import fcntl
    import hashlib
    import os
    from pathlib import Path
    import pwd
    import re
    import stat

    fields(data, 'schema action transaction lock candidate')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] != 'prepare':
        raise ValueError('invalid Mac app preparation schema or action')
    transaction, owner, candidate = data['transaction'], data['lock'], data['candidate']
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('invalid Mac app transaction identity')
    guard_owner(owner)
    fields(candidate, 'artifact sha256 bytes app files version architecture source_commit')
    if (not isinstance(candidate['sha256'], str) or re.fullmatch('[a-f0-9]{64}', candidate['sha256']) is None
            or type(candidate['bytes']) is not int or not 0 < candidate['bytes'] <= 8 * 1024**3
            or (candidate['source_commit'] is not None and (not isinstance(candidate['source_commit'], str)
                or re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}', candidate['source_commit']) is None))
            or not isinstance(candidate['version'], str) or re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', candidate['version']) is None
            or candidate['architecture'] not in {'arm64', 'x86_64'} or candidate['architecture'] != os.uname().machine):
        raise ValueError('Mac app preparation differs from its native artifact identity')
    validate_app_files(candidate['files'])
    source, artifact = Path(candidate['app']), Path(candidate['artifact'])
    if not source.is_absolute() or not artifact.is_absolute():
        raise ValueError('Mac app inputs require complete paths')
    root = trusted_directory('/opt/srv/build/lurker/protected/lab/macos-app-transactions/' + transaction, 0o700)
    descriptor = os.open(root / 'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(guard.fileno())
        if info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('Mac transaction guard has an unsafe identity')
        claim = root / 'claim.json'
        if claim.exists():
            if load_json(trusted_path(claim).read_bytes()) != data:
                raise ValueError('Mac preparation request differs from its immutable claim')
        else:
            save_record(claim, data)
        prepared, intent = root / 'prepared.json', root / 'prepare.intent.json'
        if prepared.exists():
            result = load_json(trusted_path(prepared).read_bytes())
            if result['ready']:
                if (result['reference'] != '/opt/srv/build/lurker/protected/macos-app-inputs/' + transaction + '/Lurker.app'
                        or result['prefix'] != '/opt/srv/build/lurker/protected/macos-apps/' + transaction):
                    raise ValueError('prepared Mac app paths differ from the owned transaction namespace')
                observed = observe_app_files(trusted_path(result['reference'], True), candidate['files'])
                if not observed['bytes_match'] or not observed['admin_owned']:
                    raise ValueError('protected Mac app reference changed after preparation')
                if global_installation(result['home']) != result['initial']['globals'] or os.path.lexists(result['prefix']):
                    raise ValueError('existing Mac installation changed after preparation')
            return result
        if intent.exists():
            raise ValueError('Mac preparation is unresolved; observe its original owner and child journals')
        save_record(intent, {'schema': 1, 'transaction': transaction, 'worker_pid': os.getpid()})
        home = pwd.getpwuid(owner['uid']).pw_dir
        initial = global_installation(home)
        # Keep receipts canonical across the host's /srv -> /opt/srv alias.
        installed_parent = trusted_directory('/opt/srv/build/lurker/protected/macos-apps')
        reference_parent = trusted_directory('/opt/srv/build/lurker/protected/macos-app-inputs', 0o700)
        installed, reference = installed_parent / transaction, reference_parent / transaction
        conflicts = [str(path) for path in (installed, reference) if os.path.lexists(path)]
        if conflicts:
            result = {'schema': 1, 'ready': False, 'transaction': transaction, 'reason': 'owned app namespace is already occupied',
                      'initial': {'globals': initial, 'conflicts': conflicts}}
            save_record(prepared, result)
            return result
        with os.fdopen(os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != owner['uid'] or before.st_nlink != 1 or before.st_size != candidate['bytes']:
                raise ValueError('Mac distribution input changed its source owner, type or length')
            digest = hashlib.sha256()
            total = 0
            for chunk in iter(lambda: incoming.read(1024 * 1024), b''):
                total += len(chunk)
                if total > candidate['bytes']:
                    raise ValueError('Mac distribution input grew while being verified')
                digest.update(chunk)
            after = os.fstat(incoming.fileno())
            if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    or total != candidate['bytes'] or digest.hexdigest() != candidate['sha256']):
                raise ValueError('Mac distribution bytes differ from the audited artifact')
        guard_owner(owner)
        reference.mkdir(mode=0o700)
        save_record(reference / 'owner.json', {'transaction': transaction, 'artifact_sha256': candidate['sha256'], 'files': candidate['files']})
        app = reference / 'Lurker.app'
        copy_app_files(source, app, candidate['files'], owner['uid'])
        observed = observe_app_files(app, candidate['files'])
        if not observed['bytes_match'] or not observed['admin_owned']:
            raise ValueError('protected Mac app input differs from its audited file inventory')
        signed = native_query(root, 'prepare-signature', ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], 600)
        if signed['exit'] != 0:
            raise ValueError('protected Mac app input failed native code-signature verification')
        guard_owner(owner)
        if global_installation(home) != initial or os.path.lexists(installed):
            raise ValueError('initial Mac installation changed during app preparation')
        result = {'schema': 1, 'ready': True, 'transaction': transaction, 'reference': str(app), 'prefix': str(installed),
                  'home': home, 'sha256': candidate['sha256'], 'bytes': candidate['bytes'], 'files': observed,
                  'initial': {'globals': initial, 'prefix_absent': True}, 'initial_restored': True}
        save_record(prepared, result)
        return result


ROOT_PREPARE = BASE_SOURCE + '\n' + inspect.getsource(prepare_mac) + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('Mac preparation input exceeds its bounded protocol')
 result=prepare_mac(load_json(raw));code=0
except MacNativeTimeout as error:
 result={'schema':1,'ready':False,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'ready':False,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
