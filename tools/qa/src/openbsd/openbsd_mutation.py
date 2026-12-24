"""Run journaled OpenBSD package actions under one immutable machine owner."""

import inspect

from lurker_lab.suites.packages.installed_files import observe_files
from lurker_lab.suites.bsd.bsd_directories import retire_private_directories
from .openbsd_database import inspect_database
from .openbsd_native import package_command, retire_directories
from .openbsd_processes import active_references
from .openbsd_program import AUDITOR_SOURCE
from .openbsd_state import installed_state


def verify_finished_probe(previous):
    """All read-only queries finished before the host rejected the process listing."""
    import os

    def read(path):
        return load_json(root_path(path, single=True).read_bytes())

    intent = read(previous/'intent.json')
    pid = intent['worker_pid']
    if intent['schema'] != 1 or intent['stage_before'] != 'installed' or type(pid) is not int or pid <= 1:
        raise ValueError('The OpenBSD probe has an invalid worker record')
    try:
        os.getpgid(pid)
    except ProcessLookupError:
        pass
    else:
        raise ValueError('The OpenBSD probe worker ID is still in use')
    names = {p.name for p in previous.iterdir()}
    count = len(names) - 2
    if count < 2 or names != {'intent.json', 'request.json', *(f'lifecycle-query-{i}' for i in range(1, count+1))}:
        raise ValueError('The OpenBSD probe has an incomplete journal')
    listing = ['/bin/ps', '-ax', '-o', 'pid=', '-o', 'stat=', '-o', 'lstart=', '-o', 'comm=']
    for number in range(1, count+1):
        root = previous/f'lifecycle-query-{number}'
        command = read(root/'intent.json')['argv']
        process = read(root/'process.json')
        result = read(root/'result.json')
        expected = command == listing if number == count else command[:1] == ['/usr/sbin/pkg_info']
        if (not expected or process['argv'] != command or process['pid'] != read(root/'pid.json')['pid']
                or result['process'] != process or result['exit'] != 0):
            raise ValueError('The OpenBSD probe has an unresolved native query')


def mutate_openbsd(data, *, recovery_boot=None):
    import fcntl
    import os

    fields(data, 'schema action attempt transaction lock')
    allowed = {'install', 'probe', 'remove', 'reinstall', 'restore'}
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] not in allowed:
        raise ValueError('invalid native OpenBSD lifecycle schema or action')
    for name in ('transaction', 'attempt'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid native OpenBSD transaction or attempt identity')
    owner, transaction, action, attempt = data['lock'], data['transaction'], data['action'], data['attempt']
    allow_confirmed_reboot = action in {'probe', 'restore'}
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot, recovery_boot=recovery_boot)
    after_reboot = allow_confirmed_reboot and boot_identity() != owner['boot']
    os.umask(0o022)
    root = root_path('/srv/build/lurker/protected/lab/openbsd-transactions/' + transaction, True)
    with os.fdopen(os.open(root_path(root/'guard', single=True), os.O_RDWR | os.O_NOFOLLOW), 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(root/'claim.json', single=True).read_bytes())
        if claim.get('transaction') != transaction or claim.get('lock') != owner or claim.get('action') != 'prepare':
            raise ValueError('OpenBSD lifecycle differs from its immutable preparation claim')
        candidate = claim['candidate']
        validate_bsd_files(candidate['files'], PREFIX)
        reference = root_path('/srv/build/lurker/protected/openbsd-candidates/' + transaction, True)
        package = root_path(reference/('lurker-'+candidate['version']+'.tgz'), single=True)
        prepared = load_json(root_path(root/'prepared.json', single=True).read_bytes())
        marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
        if (prepared.get('ready') is not True or prepared.get('transaction') != transaction or prepared.get('candidate') != str(package)
                or prepared.get('sha256') != candidate['sha256'] or set(os.listdir(reference)) != {package.name, 'owner.json'}
                or load_json(root_path(reference/'owner.json', single=True).read_bytes()) != marker
                or package.stat().st_size != candidate['bytes'] or sha256_file(package) != candidate['sha256']):
            raise ValueError('OpenBSD lifecycle lost its protected artifact or preparation binding')
        audited = load_json(root_path(root/'package-audit.json', single=True).read_bytes())
        if audited.get('valid') is not True or audited.get('sha256') != candidate['sha256'] or audited.get('files') != candidate['files']:
            raise ValueError('OpenBSD lifecycle lost its protected full package audit')
        if native_toolchain() != candidate['native']['toolchain']:
            raise ValueError('OpenBSD native package toolchain changed after preparation')
        actions = root_directory(root/'actions')
        state_path, proof_path = root/'state.json', root/'installed-proof.json'
        stages = {'prepared', 'installed', 'removed', 'reinstalled', 'restored'}
        journal, counter = root, 0

        def query(argv, timeout=30):
            nonlocal counter
            counter += 1
            administrator_file(argv[0])
            value = native_query(journal, 'lifecycle-query-' + str(counter), argv, timeout=timeout, limit=16*1024**2)
            return {'exit': value['exit'], 'stdout': Path(value['stdout']['path']).read_text(),
                    'stderr': Path(value['stderr']['path']).read_text()}

        def snapshot():
            guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot, recovery_boot=recovery_boot)
            return installed_state(candidate, audited, query, transaction)

        def verify_stage(stage, observation):
            if (stage in {'installed', 'reinstalled'}) != observation['installed']:
                raise ValueError('OpenBSD installed namespace differs from its recorded lifecycle stage')
            if observation['installed']:
                proof = load_json(root_path(proof_path, single=True).read_bytes())
                fields(proof, 'schema transaction sha256 registration directories')
                if (proof['schema'] != 1 or proof['transaction'] != transaction or proof['sha256'] != candidate['sha256']
                        or proof['registration'] != observation['registration'] or proof['directories'] != observation['directories']):
                    raise ValueError('OpenBSD installed registration or private directory identities changed after installation')

        if not state_path.exists():
            if after_reboot:
                raise ValueError('OpenBSD reboot requires an existing native package transaction')
            save_record(state_path, {'schema': 1, 'stage': 'prepared', 'pending': None})
        state = load_json(root_path(state_path, single=True).read_bytes())
        fields(state, 'schema stage pending')
        if type(state['schema']) is not int or state['schema'] != 1 or state['stage'] not in stages:
            raise ValueError('OpenBSD lifecycle stage is malformed')
        if after_reboot and state['stage'] not in {'installed', 'reinstalled', 'restored'}:
            raise ValueError('OpenBSD reboot requires the original installed package stage')
        if state['pending'] is not None:
            pending = state['pending']
            fields(pending, 'action attempt')
            if (pending['action'] not in allowed or not isinstance(pending['attempt'], str)
                    or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None):
                raise ValueError('OpenBSD pending action has an invalid identity')
            previous = actions/pending['attempt']
            request = load_json(root_path(previous/'request.json', single=True).read_bytes())
            if request != dict(schema=1, transaction=transaction, lock=owner, **pending):
                raise ValueError('The OpenBSD pending request changed')
            if (previous/'result.json').exists():
                terminal = load_json(root_path(previous/'result.json', single=True).read_bytes())
                if (terminal.get('transaction') != transaction or terminal.get('attempt') != pending['attempt']
                        or terminal.get('action') != pending['action'] or terminal.get('sha256') != candidate['sha256']
                        or terminal.get('stage') not in stages or type(terminal.get('exit')) is not int):
                    raise ValueError('OpenBSD terminal result does not complete its original pending action')
                stage = terminal['stage']
            elif action == 'restore' and state['stage'] == 'installed' and pending['action'] == 'probe' and not after_reboot:
                # The original probe held this same lock and could not change the package.
                stage = state['stage']
                verify_finished_probe(previous)
            else:
                raise ValueError('The OpenBSD action is unresolved')
            journal = root_directory(root/'reconciliations')/attempt
            journal.mkdir(mode=0o700)
            verify_stage(stage, snapshot())
            state = {'schema': 1, 'stage': stage, 'pending': None}
            save_record(state_path, state)
        action_root = actions/attempt
        if action_root.exists():
            if load_json(root_path(action_root/'request.json', single=True).read_bytes()) != data:
                raise ValueError('OpenBSD attempt changed its action or owner')
            if not (action_root/'result.json').exists():
                raise ValueError('OpenBSD attempt has no terminal result; do not restart it')
            return load_json(root_path(action_root/'result.json', single=True).read_bytes())
        if state['stage'] == 'restored' and action != 'probe':
            raise ValueError('OpenBSD transaction already restored its initial installation')
        if action in {'install', 'remove', 'reinstall'} and state['stage'] != {'install': 'prepared', 'remove': 'installed', 'reinstall': 'removed'}[action]:
            raise ValueError('OpenBSD action is outside its declared lifecycle sequence')
        action_root.mkdir(mode=0o700)
        journal = action_root
        save_record(action_root/'request.json', data)
        save_record(action_root/'intent.json', {'schema': 1, 'worker_pid': os.getpid(), 'stage_before': state['stage']})
        save_record(state_path, {'schema': 1, 'stage': state['stage'], 'pending': {'action': action, 'attempt': attempt}})
        context = verify_context(candidate['native'], query)
        selection = query(['/usr/sbin/pkg_info', '-q', '-m'])
        if selection['exit'] != 0 or selection['stderr']:
            raise ValueError('OpenBSD manual package selection is unavailable')
        selection_path = root/'manual-selection.json'
        if selection_path.exists():
            if load_json(root_path(selection_path, single=True).read_bytes()) != selection:
                raise ValueError('OpenBSD manual package selection changed after the first action')
        elif state['stage'] != 'prepared':
            raise ValueError('OpenBSD lifecycle lost its original manual package selection')
        else:
            save_record(selection_path, selection)
        before = snapshot()
        verify_stage(state['stage'], before)
        references = active_references(['/'+name for name in candidate['files']] + ['/'+name for name in before['directories']], query)
        save_record(action_root/'references.json', references)
        processes, code, next_stage, native_log = references['processes'], 0, state['stage'], ''
        if action == 'probe':
            after = before
        elif processes:
            code, after = 75, before
        elif action in {'install', 'reinstall'}:
            fresh = inspect_openbsd(package, candidate['sha256'], candidate['files'], candidate['version'], candidate['release'],
                                   candidate['architecture'], candidate['dependencies'], candidate['wantlibs'])
            if fresh != audited:
                raise ValueError('OpenBSD protected archive audit changed before installation')
            if verify_context(candidate['native'], query) != context:
                raise ValueError('OpenBSD native runtime changed before package installation')
            guard_owner(owner)
            installed = query(package_command(transaction, 'install', candidate['version']), timeout=3600)
            code, native_log = installed['exit'], installed['stdout'] + installed['stderr']
            after = snapshot()
            if after['installed']:
                next_stage = 'installed' if action == 'install' else 'reinstalled'
                save_record(proof_path, {'schema': 1, 'transaction': transaction, 'sha256': candidate['sha256'],
                                         'registration': after['registration'], 'directories': after['directories']})
            elif code == 0:
                raise ValueError('successful OpenBSD installation did not publish its admitted payload')
        else:
            if before['installed']:
                guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot, recovery_boot=recovery_boot)
                removed = query(package_command(transaction, 'remove', candidate['version']), timeout=600)
                code, native_log = removed['exit'], removed['stdout'] + removed['stderr']
                if code == 0:
                    retired = retire_directories(before['directories'], candidate['native']['database'], query)
                    save_record(action_root/'retired-directories.json', retired)
            after = snapshot()
            if after['absent']:
                next_stage = 'removed' if action == 'remove' else 'restored'
            elif code == 0:
                raise ValueError('successful OpenBSD removal did not restore namespace absence')
        guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot, recovery_boot=recovery_boot)
        if verify_context(candidate['native'], query) != context:
            raise ValueError('OpenBSD native runtime changed during the package action')
        if query(['/usr/sbin/pkg_info', '-q', '-m']) != selection:
            raise ValueError('OpenBSD package action changed native manual selection')
        verify_stage(next_stage, after)
        result = {'schema': 1, 'transaction': transaction, 'action': action, 'attempt': attempt, 'exit': code, 'stage': next_stage,
                  'sha256': candidate['sha256'], 'path': '/usr/local/bin/lurker', 'files': after['files'],
                  'candidate_processes': processes, 'initial_restored': after['absent'], 'native_log': native_log[:65536]}
        if 'relinked_runtime' in context:
            result['relinked_runtime'] = context['relinked_runtime']
        save_record(action_root/'result.json', result)
        save_record(state_path, {'schema': 1, 'stage': next_stage, 'pending': None})
        return result


FUNCTIONS = (retire_private_directories, observe_files, inspect_database, package_command, retire_directories, active_references, installed_state, verify_finished_probe, mutate_openbsd)
MUTATION_SOURCE = AUDITOR_SOURCE + '\n' + '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
ROOT_MUTATE = MUTATION_SOURCE + '''
import sys
try:
 raw=sys.stdin.buffer.read(1024**2+1)
 if len(raw)>1024**2:raise ValueError('OpenBSD lifecycle exceeds its bounded protocol')
 result=mutate_openbsd(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
