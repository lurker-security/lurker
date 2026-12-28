"""Prepare and independently inspect a protected Arch under its machine owner."""

import inspect

from .arch_program import AUDITOR_SOURCE


def prepare_arch(data):
    import fcntl
    import os
    import shutil

    fields(data, 'schema action transaction lock candidate')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] != 'prepare':
        raise ValueError('invalid native Arch preparation schema or action')
    transaction, owner, candidate = data['transaction'], data['lock'], data['candidate']
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('invalid native Arch transaction identity')
    fields(candidate, 'package sha256 bytes files version architecture distribution glibc_floor source_commit')
    digest(candidate['sha256'])
    if candidate['source_commit'] is not None:
        digest(candidate['source_commit'], git=True)
    validate_files(candidate['files'])
    if type(candidate['bytes']) is not int or not 0 < candidate['bytes'] <= 8 * 1024**3:
        raise ValueError('native Arch candidate length is outside its bounds')
    if (not isinstance(candidate['version'], str) or re.fullmatch(r'[0-9][0-9A-Za-z.+_]*', candidate['version']) is None
            or candidate['architecture'] != platform.machine() or candidate['architecture'] not in {'x86_64', 'aarch64'}
            or not isinstance(candidate['glibc_floor'], str) or re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', candidate['glibc_floor']) is None
            or not isinstance(candidate['package'], str) or not Path(candidate['package']).is_absolute()):
        raise ValueError('native Arch candidate has invalid version, architecture, libc floor or source path')
    guard_owner(owner)
    if owner['host_id'] != 'archlinux' or candidate['distribution'] != 'arch':
        raise ValueError('native Arch candidate differs from the machine-lock distribution')
    root_path(PACMAN_DB, True)
    for value in (PACMAN, ZSTD):
        administrator_file(value)
    root = root_directory('/srv/build/lurker/protected/lab/arch-transactions/' + transaction)
    reference = Path('/srv/build/lurker/protected/arch-candidates') / transaction
    protected = reference/'candidate.pkg.tar.zst'
    marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
    descriptor = os.open(root/'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(root/'guard')
        claim = root/'claim.json'
        if claim.exists():
            if load_json(root_path(claim).read_bytes()) != data:
                raise ValueError('native Arch preparation differs from its immutable claim')
        else:
            save_record(claim, data)
        terminal = root/'prepared.json'
        if terminal.exists():
            if root_path(root/'pacman.conf').read_text() != configuration_text(root, candidate['architecture']):
                raise ValueError('native Arch transaction configuration changed')
            result = load_json(root_path(terminal).read_bytes())
            if result.get('transaction') != transaction or type(result.get('ready')) is not bool:
                raise ValueError('native Arch preparation has a malformed terminal result')
            if result['ready']:
                root_path(reference, True)
                if (result.get('candidate') != str(protected) or result.get('sha256') != candidate['sha256']
                        or set(os.listdir(reference)) != {'candidate.pkg.tar.zst', 'owner.json'}
                        or load_json(root_path(reference/'owner.json').read_bytes()) != marker
                        or root_path(protected).stat().st_size != candidate['bytes'] or sha256_file(protected) != candidate['sha256']):
                    raise ValueError('protected Arch preparation bytes or owner changed')
            guard_owner(owner)
            return result
        intent = root/'prepare.intent.json'
        if intent.exists():
            raise ValueError('native Arch preparation is unresolved; observe its original child and intent')
        save_record(intent, {'schema': 1, 'transaction': transaction, 'worker_pid': os.getpid()})
        config = write_configuration(root, candidate['architecture'])
        base = [PACMAN, '--config', str(config), '--color', 'never']
        registered = native_query(root, 'initial-registration', [*base, '-Q', 'lurker'], timeout=30, limit=1024**2)
        database = native_query(root, 'verify-database', [*base, '-Dk'], timeout=30, limit=1024**2)
        registration = {'exit': registered['exit'], 'stdout': Path(registered['stdout']['path']).read_text(),
                        'stderr': Path(registered['stderr']['path']).read_text()}
        conflicts = [name for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)] if os.path.lexists(name)]
        absent = registration == {'exit': 1, 'stdout': '', 'stderr': "error: package 'lurker' was not found\n"}
        initial = {'package_absent': absent, 'registration': registration, 'conflicts': conflicts,
                   'database_valid': database['exit'] == 0 and Path(database['stdout']['path']).read_text() == 'No database errors have been found!\n' and database['stderr']['bytes'] == 0}
        guard_owner(owner)
        if not absent or conflicts or not initial['database_valid']:
            result = {'schema': 1, 'ready': False, 'transaction': transaction, 'initial': initial,
                      'reason': 'initial installation requires a verified export or its native namespace is not absent and healthy'}
            save_record(terminal, result)
            return result
        root_directory(reference.parent, 0o755)
        reference.mkdir(mode=0o700)
        source = Path(candidate['package'])
        if not source.is_absolute():
            raise ValueError('native Arch source must be a complete path')
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != owner['uid'] or before.st_nlink != 1 or before.st_size != candidate['bytes']:
                raise ValueError('native Arch source lost its login-user ownership or byte length')
            with protected.open('xb') as outgoing:
                shutil.copyfileobj(incoming, outgoing, 1024**2)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError('native Arch source changed while making its protected copy')
        protected.chmod(0o444)
        root_path(protected)
        save_record(reference/'owner.json', marker)
        inspected = inspect_arch(protected, candidate['sha256'], candidate['files'], candidate['version'], candidate['architecture'],
                                candidate['glibc_floor'], root/'package-audit')
        save_record(root/'package-audit.json', inspected)
        guard_owner(owner)
        # Preparation cannot create an installation. Preserve the initial
        # absence through the complete privileged package inspection.
        if any(os.path.lexists(name) for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)]):
            raise ValueError('native Arch installation namespace changed during preparation')
        result = {'schema': 1, 'ready': True, 'transaction': transaction, 'initial': initial,
                  'candidate': str(protected), 'sha256': inspected['sha256'], 'bytes': inspected['bytes'], 'initial_restored': True}
        save_record(terminal, result)
        return result


ROOT_PREPARE = AUDITOR_SOURCE + '\n' + inspect.getsource(prepare_arch) + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('native Arch preparation exceeds its bounded protocol')
 result=prepare_arch(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
