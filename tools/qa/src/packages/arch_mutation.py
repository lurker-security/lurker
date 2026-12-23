"""Fixed Arch lifecycle actions with immutable attempts and native ownership."""

import inspect

from .installed_files import observe_files
from lurker_lab.suites.linux.linux_processes import active_references
from .arch_program import AUDITOR_SOURCE


def mutate_arch(data):
    import fcntl
    import os

    fields(data, 'schema action attempt transaction lock')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}:
        raise ValueError('invalid native Arch lifecycle schema or action')
    for name in ('transaction', 'attempt'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid native Arch transaction or attempt identity')
    owner, transaction, action, attempt = data['lock'], data['transaction'], data['action'], data['attempt']

    def check_owner():
        guard_owner(owner, allow_confirmed_reboot=action != 'install')

    check_owner()
    root = root_path('/srv/build/lurker/protected/lab/arch-transactions/' + transaction, True)
    with os.fdopen(os.open(root_path(root/'guard'), os.O_RDWR | os.O_NOFOLLOW), 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(root/'claim.json').read_bytes())
        if claim.get('transaction') != transaction or claim.get('lock') != owner or claim.get('action') != 'prepare':
            raise ValueError('native Arch lifecycle differs from its immutable preparation claim')
        candidate = claim['candidate']
        validate_files(candidate['files'])
        reference = root_path('/srv/build/lurker/protected/arch-candidates/' + transaction, True)
        package = root_path(reference/'candidate.pkg.tar.zst')
        prepared = load_json(root_path(root/'prepared.json').read_bytes())
        marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
        if (prepared.get('ready') is not True or prepared.get('transaction') != transaction or prepared.get('candidate') != str(package)
                or prepared.get('sha256') != candidate['sha256'] or set(os.listdir(reference)) != {'candidate.pkg.tar.zst', 'owner.json'}
                or load_json(root_path(reference/'owner.json').read_bytes()) != marker
                or package.stat().st_size != candidate['bytes'] or sha256_file(package) != candidate['sha256']):
            raise ValueError('native Arch lifecycle lost its protected artifact or preparation binding')
        root_path(PACMAN_DB, True)
        config = root_path(root/'pacman.conf')
        if config.read_text() != configuration_text(root, candidate['architecture']):
            raise ValueError('native Arch transaction configuration changed')
        for value in (PACMAN, ZSTD):
            administrator_file(value)
        audit = load_json(root_path(root/'package-audit.json').read_bytes())
        if audit.get('valid') is not True or audit.get('sha256') != candidate['sha256'] or audit.get('files') != candidate['files']:
            raise ValueError('native Arch transaction lost its protected full package audit')
        base = [PACMAN, '--config', str(config), '--color', 'never', '--noconfirm']
        public = ['/usr/lib/lurker', *sorted('/' + name for name in PUBLIC)]
        expected_registration = 'lurker ' + candidate['version'] + '-1\n'

        def snapshot(journal, label):
            check_owner()
            query = native_query(journal, label + '-registration', [*base, '-Q', 'lurker'], timeout=30, limit=1024**2)
            registered = {'exit': query['exit'], 'stdout': Path(query['stdout']['path']).read_text(),
                          'stderr': Path(query['stderr']['path']).read_text()}
            absent_registration = registered == {'exit': 1, 'stdout': '', 'stderr': "error: package 'lurker' was not found\n"}
            same_registration = registered == {'exit': 0, 'stdout': expected_registration, 'stderr': ''}
            if not (absent_registration or same_registration):
                raise ValueError('native Arch registration is neither absent nor the admitted candidate')
            observed = observe_files(candidate['files'])
            absent = absent_registration and len(observed['missing']) == observed['expected_files'] and not any(os.path.lexists(path) for path in public)
            installed = same_registration and observed['bytes_match'] and observed['admin_owned']
            if installed:
                registration = root_path(Path(PACMAN_DB)/'local'/('lurker-' + candidate['version'] + '-1'), True)
                if set(os.listdir(registration)) != {'desc', 'files', 'mtree'}:
                    raise ValueError('installed Arch registration has unexpected scripts or metadata entries')
                for name in ('desc', 'files', 'mtree'):
                    root_path(registration/name)
                inspected = inspect_database((registration/'desc').read_bytes(), (registration/'files').read_bytes(), candidate, audit)
                save_record(journal/(label + '-database.json'), inspected)
                listing = native_query(journal, label + '-file-list', [*base, '-Qql', 'lurker'], timeout=30, limit=16 * 1024**2)
                paths = Path(listing['stdout']['path']).read_text().splitlines()
                expected_paths = ['/' + name for name in candidate['files']] + ['/' + name + '/' for name in audit['directories']]
                if listing['exit'] != 0 or listing['stderr']['bytes'] or set(paths) != set(expected_paths) or len(paths) != len(expected_paths):
                    raise ValueError('native Arch removal file list differs from the complete audited scope')
            if not (absent or installed):
                raise ValueError('native Arch registration and installed namespace have an unresolved partial state')
            return {'registration': registered, 'files': observed, 'installed': installed, 'absent': absent}

        def verify_stage(stage, observation):
            if (stage in {'installed', 'reinstalled'}) != observation['installed']:
                raise ValueError('native Arch namespace differs from its recorded lifecycle stage')

        stages = {'prepared', 'installed', 'removed', 'reinstalled', 'restored'}
        actions = root_directory(root/'actions')
        state_path = root/'state.json'
        if not state_path.exists():
            initial = snapshot(root, 'initial-state')
            if not initial['absent']:
                raise ValueError('native Arch candidate was installed before its installation intent')
            save_record(state_path, {'schema': 1, 'stage': 'prepared', 'pending': None})
        state = load_json(root_path(state_path).read_bytes())
        fields(state, 'schema stage pending')
        if type(state['schema']) is not int or state['schema'] != 1 or state['stage'] not in stages:
            raise ValueError('native Arch lifecycle stage is malformed')
        if state['pending'] is not None:
            pending = state['pending']
            fields(pending, 'action attempt')
            if (not isinstance(pending['attempt'], str) or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None
                    or pending['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}):
                raise ValueError('native Arch pending action has an invalid identity')
            previous = actions/pending['attempt']
            if not (previous/'result.json').exists():
                raise ValueError('native Arch action is unresolved; retain its original process and intent')
            request = load_json(root_path(previous/'request.json').read_bytes())
            terminal = load_json(root_path(previous/'result.json').read_bytes())
            if (request.get('lock') != owner or request.get('transaction') != transaction or request.get('action') != pending['action']
                    or terminal.get('transaction') != transaction or terminal.get('action') != pending['action']
                    or terminal.get('attempt') != pending['attempt'] or terminal.get('stage') not in stages
                    or type(terminal.get('exit')) is not int):
                raise ValueError('native Arch terminal result does not complete its pending action')
            verify_stage(terminal['stage'], snapshot(root, 'reconcile-' + attempt))
            state = {'schema': 1, 'stage': terminal['stage'], 'pending': None}
            save_record(state_path, state)
        action_root = actions/attempt
        if action_root.exists():
            if load_json(root_path(action_root/'request.json').read_bytes()) != data:
                raise ValueError('native Arch attempt changed its action or owner')
            if not (action_root/'result.json').exists():
                raise ValueError('native Arch attempt has no terminal result; do not restart it')
            return load_json(root_path(action_root/'result.json').read_bytes())
        if state['stage'] == 'restored' and action != 'probe':
            raise ValueError('native Arch transaction already restored its initial installation')
        if action in {'install', 'remove', 'reinstall'} and state['stage'] != {'install': 'prepared', 'remove': 'installed', 'reinstall': 'removed'}[action]:
            raise ValueError('native Arch action is outside its declared lifecycle sequence')
        action_root.mkdir(mode=0o700)
        save_record(action_root/'request.json', data)
        save_record(action_root/'intent.json', {'schema': 1, 'worker_pid': os.getpid(), 'stage_before': state['stage']})
        save_record(state_path, {'schema': 1, 'stage': state['stage'], 'pending': {'action': action, 'attempt': attempt}})
        before = snapshot(action_root, 'before')
        verify_stage(state['stage'], before)
        references = active_references(['/' + name for name in candidate['files']])
        save_record(action_root/'references.json', references)
        processes, code, next_stage, native_log = references['processes'], 0, state['stage'], ''
        if action == 'probe':
            after = before
        elif processes:
            code, after = 75, before
        elif action in {'install', 'reinstall'}:
            inspect_arch(package, candidate['sha256'], candidate['files'], candidate['version'], candidate['architecture'],
                        candidate['glibc_floor'], action_root/'package-audit')
            check_owner()
            test = native_query(action_root, 'install-test', [*base, '-T', *audit['metadata']['dependencies']], timeout=120, limit=1024**2)
            code = test['exit']
            native_log = Path(test['stdout']['path']).read_text() + Path(test['stderr']['path']).read_text()
            if code == 0:
                check_owner()
                installed = native_query(action_root, 'install', [*base, '-U', '--noscriptlet', str(package)], timeout=3600, limit=1024**2)
                code = installed['exit']
                native_log += Path(installed['stdout']['path']).read_text() + Path(installed['stderr']['path']).read_text()
            after = snapshot(action_root, 'after')
            if after['installed']:
                next_stage = 'installed' if action == 'install' else 'reinstalled'
            elif code == 0:
                raise ValueError('successful native Arch installation did not publish its admitted payload')
        else:
            if before['installed']:
                check_owner()
                removed = native_query(action_root, 'erase', [*base, '-R', '--noscriptlet', 'lurker'], timeout=3600, limit=1024**2)
                code = removed['exit']
                native_log = Path(removed['stdout']['path']).read_text() + Path(removed['stderr']['path']).read_text()
            after = snapshot(action_root, 'after')
            if after['absent']:
                next_stage = 'removed' if action == 'remove' else 'restored'
            elif code == 0:
                raise ValueError('successful native Arch removal did not restore namespace absence')
        check_owner()
        verify_stage(next_stage, after)
        result = {'schema': 1, 'transaction': transaction, 'action': action, 'attempt': attempt, 'exit': code, 'stage': next_stage,
                  'sha256': candidate['sha256'], 'path': '/usr/lib/lurker/bin/lurker', 'files': after['files'],
                  'candidate_processes': processes, 'initial_restored': after['absent'], 'native_log': native_log[:65536]}
        save_record(action_root/'result.json', result)
        save_record(state_path, {'schema': 1, 'stage': next_stage, 'pending': None})
        return result


ROOT_MUTATE = AUDITOR_SOURCE + '\n' + inspect.getsource(observe_files) + '\n' + inspect.getsource(active_references) + '\n' + inspect.getsource(mutate_arch) + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('native Arch lifecycle exceeds its bounded protocol')
 result=mutate_arch(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
