"""Prepare an audited protected Gentoo repository under its machine owner."""

import inspect

from .gentoo_program import AUDITOR_SOURCE


def prepare_gentoo(data):
    import fcntl
    import os
    import shutil

    fields(data, 'schema action transaction lock candidate')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] != 'prepare':
        raise ValueError('invalid native Gentoo preparation schema or action')
    transaction, owner, candidate = data['transaction'], data['lock'], data['candidate']
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('invalid native Gentoo transaction identity')
    fields(candidate, 'package sha256 bytes files version architecture distribution glibc_floor source_commit')
    digest(candidate['sha256'])
    validate_files(candidate['files'])
    repository_files(candidate['version'], candidate['source_commit'], candidate['architecture'], candidate['glibc_floor'])
    if (type(candidate['bytes']) is not int or not 0 < candidate['bytes'] <= 8 * 1024**3
            or candidate['architecture'] != platform.machine() or not isinstance(candidate['package'], str)
            or not Path(candidate['package']).is_absolute()):
        raise ValueError('native Gentoo candidate has an invalid length, architecture or source path')
    guard_owner(owner)
    if owner['host_id'] != 'gentoo' or candidate['distribution'] != 'gentoo':
        raise ValueError('native Gentoo candidate differs from the machine-lock distribution')
    root_path('/var/db/pkg', True)
    category = Path('/var/db/pkg/app-crypt')
    if category.exists() or category.is_symlink():
        root_path(category, True)
    root = root_directory('/srv/build/lurker/protected/lab/gentoo-transactions/' + transaction)
    reference = Path('/srv/build/lurker/protected/gentoo-candidates') / transaction
    protected = reference/'candidate.gentoo.tar.gz'
    marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
    descriptor = os.open(root/'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(root/'guard')
        claim = root/'claim.json'
        if claim.exists():
            if load_json(root_path(claim).read_bytes()) != data:
                raise ValueError('native Gentoo preparation differs from its immutable claim')
        else:
            save_record(claim, data)
        terminal = root/'prepared.json'
        if terminal.exists():
            result = load_json(root_path(terminal).read_bytes())
            if result.get('transaction') != transaction or type(result.get('ready')) is not bool:
                raise ValueError('native Gentoo preparation has a malformed terminal result')
            if result['ready']:
                check_distdir(root, reference)
                if (result.get('candidate') != str(protected) or result.get('sha256') != candidate['sha256']
                        or load_json(root_path(reference/'owner.json').read_bytes()) != marker
                        or root_path(protected).stat().st_size != candidate['bytes'] or sha256_file(protected) != candidate['sha256']
                        or reference_inventory(reference) != load_json(root_path(root/'reference.json').read_bytes())):
                    raise ValueError('protected Gentoo preparation bytes, recipe, distfile or owner changed')
            guard_owner(owner)
            return result
        intent = root/'prepare.intent.json'
        if intent.exists():
            raise ValueError('native Gentoo preparation is unresolved; observe its original child and intent')
        save_record(intent, {'schema': 1, 'transaction': transaction, 'worker_pid': os.getpid()})
        selection = selected_packages()
        save_record(root/'selected.json', selection)
        registered = native_query(root, 'initial-registration', portage_command(root, None, 'portageq', ['match', '/', 'app-crypt/lurker']), timeout=30, limit=1024**2)
        manager = native_query(root, 'native-manager-query', portage_command(root, None, 'portageq', ['has_version', '/', 'sys-apps/portage']), timeout=30, limit=1024**2)
        registration = {'exit': registered['exit'], 'stdout': Path(registered['stdout']['path']).read_text(),
                        'stderr': Path(registered['stderr']['path']).read_text()}
        conflicts = [name for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)] if os.path.lexists(name)]
        registrations = sorted(str(path) for path in category.glob('lurker-*'))
        absent = registration == {'exit': 0, 'stdout': '', 'stderr': ''} and not registrations
        initial = {'package_absent': absent, 'registration': registration, 'registrations': registrations, 'conflicts': conflicts,
                   'native_manager_registered': manager['exit'] == 0 and manager['stdout']['bytes'] == 0 and manager['stderr']['bytes'] == 0,
                   'selected': selection}
        guard_owner(owner)
        if selected_packages() != selection:
            raise ValueError('Portage selected-package state changed during preparation')
        if not absent or conflicts or not initial['native_manager_registered']:
            result = {'schema': 1, 'ready': False, 'transaction': transaction, 'initial': initial,
                      'reason': 'initial installation requires a verified export or its native namespace is not absent and queryable'}
            save_record(terminal, result)
            return result
        master = native_query(root, 'gentoo-repository', portage_command(root, None, 'portageq',
                              ['get_repo_path', '/', 'gentoo']), timeout=30, limit=4096)
        if master['exit'] != 0 or master['stderr']['bytes'] or not 0 < master['stdout']['bytes'] <= 4096:
            raise ValueError('native Portage could not determine its Gentoo master repository')
        master_path = gentoo_repository(root_path(master['stdout']['path']).read_text().removesuffix('\n'))
        root_directory(reference.parent, 0o755)
        reference.mkdir(mode=0o755)
        with os.fdopen(os.open(candidate['package'], os.O_RDONLY | os.O_NOFOLLOW), 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != owner['uid'] or before.st_nlink != 1 or before.st_size != candidate['bytes']:
                raise ValueError('native Gentoo source lost its login-user ownership or byte length')
            with protected.open('xb') as outgoing:
                shutil.copyfileobj(incoming, outgoing, 1024**2)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError('native Gentoo source changed while making its protected copy')
        protected.chmod(0o444)
        root_path(protected)
        save_record(reference/'owner.json', marker)
        inspected = inspect_gentoo(protected, candidate['sha256'], candidate['files'], candidate['version'], candidate['source_commit'],
                                  candidate['architecture'], candidate['glibc_floor'])
        if inspected['archive_owner']['uid'] != owner['uid']:
            raise ValueError('Gentoo archive metadata differs from its native login-user build owner')
        save_record(root/'package-audit.json', inspected)
        inventory = seal_repository(reference, protected, candidate, inspected)
        save_record(root/'reference.json', inventory)
        info = reference.lstat()
        save_record(root/'reference-id.json', [info.st_dev, info.st_ino])
        create_distdir(root, reference)
        guard_owner(owner)
        if (selected_packages() != selection or any(category.glob('lurker-*'))
                or any(os.path.lexists(name) for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)])):
            raise ValueError('native Gentoo installation namespace or selected-package state changed during preparation')
        result = {'schema': 1, 'ready': True, 'transaction': transaction, 'initial': initial, 'gentoo_repository': master_path,
                  'candidate': str(protected), 'sha256': inspected['sha256'], 'bytes': inspected['bytes'], 'initial_restored': True}
        save_record(terminal, result)
        return result


ROOT_PREPARE = AUDITOR_SOURCE + '\n' + inspect.getsource(prepare_gentoo) + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('native Gentoo preparation exceeds its bounded protocol')
 result=prepare_gentoo(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
