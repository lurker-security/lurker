"""Seal an OpenBSD candidate under its machine owner without installing it."""

import inspect

from .openbsd_program import AUDITOR_SOURCE


def namespace_state(query):
    import os
    registered = query(['/usr/sbin/pkg_info', '-q', '-e', 'lurker-*'])
    database = root_path('/var/db/pkg', True)
    registrations = sorted(str(path) for pattern in ('lurker-*', 'partial-lurker-*') for path in database.glob(pattern))
    conflicts = [value for value in ('/usr/local/bin/lurker', '/usr/local/bin/lurker-helper', '/usr/local/bin/lurker-desktop',
                                     '/usr/local/libexec/lurker', '/usr/local/share/lurker') if os.path.lexists(value)]
    return {'package_absent': registered == {'exit': 1, 'stdout': '', 'stderr': ''} and not registrations,
            'registration': registered, 'registrations': registrations, 'conflicts': conflicts}


def prepare_openbsd(data):
    import fcntl
    import os
    import shutil

    fields(data, 'schema action transaction lock candidate')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] != 'prepare':
        raise ValueError('invalid native OpenBSD preparation schema or action')
    transaction, candidate, owner = data['transaction'], data['candidate'], data['lock']
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('invalid native OpenBSD transaction identity')
    fields(candidate, 'package sha256 bytes files version release architecture dependencies wantlibs source_commit native')
    digest(candidate['sha256'])
    digest(candidate['source_commit'], git=True)
    validate_bsd_files(candidate['files'], PREFIX)
    validate_dependencies(candidate['dependencies'])
    validate_wantlibs(candidate['wantlibs'])
    if (type(candidate['bytes']) is not int or not 0 < candidate['bytes'] <= 8*1024**3
            or not isinstance(candidate['package'], str) or not Path(candidate['package']).is_absolute()
            or not isinstance(candidate['version'], str) or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', candidate['version']) is None
            or len(candidate['version']) > 100 or not isinstance(candidate['native'], dict)
            or any(candidate[name] != candidate['native'].get(name) for name in ('release', 'architecture', 'dependencies', 'wantlibs'))):
        raise ValueError('OpenBSD candidate length, identity, path or native context is invalid')
    guard_owner(owner)
    root = root_directory('/var/db/lurker-lab/openbsd-transactions/'+transaction)
    reference = Path('/usr/local/share/lurker-lab/openbsd-candidates')/transaction
    protected = reference/('lurker-'+candidate['version']+'.tgz')
    marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
    descriptor = os.open(root/'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(root/'guard', single=True)
        claim = root/'claim.json'
        if claim.exists():
            if load_json(root_path(claim, single=True).read_bytes()) != data:
                raise ValueError('OpenBSD preparation differs from its immutable claim')
        else:
            save_record(claim, data)
        terminal = root/'prepared.json'
        if terminal.exists():
            result = load_json(root_path(terminal, single=True).read_bytes())
            if result.get('transaction') != transaction or type(result.get('ready')) is not bool:
                raise ValueError('OpenBSD preparation has a malformed terminal record')
            if result['ready']:
                root_path(reference, True)
                if (result.get('candidate') != str(protected) or result.get('sha256') != candidate['sha256']
                        or set(os.listdir(reference)) != {protected.name, 'owner.json'}
                        or load_json(root_path(reference/'owner.json', single=True).read_bytes()) != marker
                        or root_path(protected, single=True).stat().st_size != candidate['bytes'] or sha256_file(protected) != candidate['sha256']
                        or stat.S_IMODE(root_path(root/'tmp', True).stat().st_mode) != 0o700):
                    raise ValueError('protected OpenBSD candidate, temporary directory or owner changed')
            guard_owner(owner)
            return result
        intent = root/'prepare.intent.json'
        if intent.exists():
            raise ValueError('OpenBSD preparation is unresolved; observe its original child and intent')
        save_record(intent, {'schema': 1, 'transaction': transaction, 'worker_pid': os.getpid()})
        counter = 0

        def query(argv):
            nonlocal counter
            counter += 1
            root_path(argv[0])
            result = native_query(root, 'prepare-probe-'+str(counter), argv, timeout=30, limit=1024**2)
            return {'exit': result['exit'], 'stdout': Path(result['stdout']['path']).read_text(),
                    'stderr': Path(result['stderr']['path']).read_text()}

        try:
            context = verify_context(candidate['native'], query)
        except ValueError as error:
            # No protected package copy or native package action exists at this point.
            result = {'schema': 1, 'ready': False, 'transaction': transaction, 'reason': str(error)}
            save_record(terminal, result)
            return result
        save_record(root/'native-context.json', context)
        initial = namespace_state(query)
        guard_owner(owner)
        if not initial['package_absent'] or initial['conflicts']:
            result = {'schema': 1, 'ready': False, 'transaction': transaction, 'initial': initial,
                      'reason': 'initial installation or conflicting paths require a verified export and restoration data'}
            save_record(terminal, result)
            return result
        root_directory(root/'tmp')
        root_directory(reference.parent, 0o755)
        reference.mkdir(mode=0o700)
        with os.fdopen(os.open(candidate['package'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != owner['uid'] or before.st_nlink != 1 or before.st_size != candidate['bytes']:
                raise ValueError('OpenBSD source lost its login-user ownership, link count or length')
            with protected.open('xb') as outgoing:
                shutil.copyfileobj(incoming, outgoing, 1024**2)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError('OpenBSD source changed while making its protected copy')
        protected.chmod(0o444)
        root_path(protected, single=True)
        save_record(reference/'owner.json', marker)
        audited = inspect_openbsd(protected, candidate['sha256'], candidate['files'], candidate['version'], candidate['release'],
                                  candidate['architecture'], candidate['dependencies'], candidate['wantlibs'])
        save_record(root/'package-audit.json', audited)
        descriptor = os.open(reference.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if verify_context(candidate['native'], query) != context:
            raise ValueError('OpenBSD native runtime changed during package preparation')
        if namespace_state(query) != initial:
            raise ValueError('OpenBSD installation namespace changed during preparation')
        guard_owner(owner)
        result = {'schema': 1, 'ready': True, 'transaction': transaction, 'initial': initial,
                  'candidate': str(protected), 'sha256': audited['sha256'], 'bytes': audited['bytes'], 'initial_restored': True}
        if 'relinked_runtime' in context:
            result['relinked_runtime'] = context['relinked_runtime']
        save_record(terminal, result)
        return result


ROOT_PREPARE = AUDITOR_SOURCE+'\n'+inspect.getsource(namespace_state)+'\n'+inspect.getsource(prepare_openbsd)+'''
import sys
try:
 raw=sys.stdin.buffer.read(16*1024**2+1)
 if len(raw)>16*1024**2:raise ValueError('OpenBSD preparation exceeds its bounded protocol')
 result=prepare_openbsd(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
