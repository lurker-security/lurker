"""Fixed Gentoo lifecycle actions with immutable attempts and native ownership."""

import inspect

from .installed_files import observe_files
from lurker_lab.suites.linux.linux_processes import active_references
from .gentoo_program import AUDITOR_SOURCE
from .gentoo_state import installation_evidence, registration_snapshot


def retire_gentoo(root, reference, result):
    """Keep the protected journal. Retire both grants only after a verified restore."""
    import os
    import shutil

    if (result['action'] != 'restore' or result['exit'] != 0 or result['stage'] != 'restored'
            or result['initial_restored'] is not True or result['candidate_processes'] != []):
        return result
    if (result['transaction'] != root.name or reference.name != root.name
            or load_json(root_path(root/'state.json').read_bytes()) != {'schema': 1, 'stage': 'restored', 'pending': None}):
        raise ValueError('Gentoo has no completed restore for these grants')
    lease = root_path('/srv/build/lurker/protected/gentoo-distfiles', True) / root.name
    receipt = root/'released.json'
    proof = {'attempt': result['attempt'], 'transaction': root.name}
    if os.path.lexists(receipt):
        if (load_json(root_path(receipt).read_bytes()) != proof or os.path.lexists(lease)
                or os.path.lexists(reference)):
            raise ValueError('A retired Gentoo grant changed')
        return result | {'grants_released': True}

    if os.path.lexists(reference):
        info = root_path(reference, True).lstat()
        if ([info.st_dev, info.st_ino] != load_json(root_path(root/'reference-id.json').read_bytes())
                or reference_inventory(reference) != load_json(root_path(root/'reference.json').read_bytes())):
            raise ValueError('The Gentoo repository changed before release')
    if os.path.lexists(lease) and check_distdir(root, reference) != lease:
        raise ValueError('The Gentoo work lease changed before release')
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    if (not mounts or not shutil.rmtree.avoids_symlink_attacks
            or any(Path(row.split()[4]).is_relative_to(tree) for row in mounts for tree in (lease, reference))):
        raise ValueError('Cannot confirm unmounted Gentoo grants')
    for path in (lease, reference):
        if os.path.lexists(path):
            shutil.rmtree(path)
        if os.path.lexists(path):
            raise ValueError('The Gentoo grant is still present')
    save_record(receipt, proof)
    return result | {'grants_released': True}


def mutate_gentoo(data, *, recovery_boot=None):
    import fcntl
    import os

    fields(data, 'schema action attempt transaction lock')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}:
        raise ValueError('invalid native Gentoo lifecycle schema or action')
    for name in ('transaction', 'attempt'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid native Gentoo transaction or attempt identity')
    owner, transaction, action, attempt = data['lock'], data['transaction'], data['action'], data['attempt']

    def check_owner():
        guard_owner(owner, allow_confirmed_reboot=action != 'install',
                    recovery_boot=recovery_boot if action in {'probe', 'restore'} else None)

    check_owner()
    root = root_path('/srv/build/lurker/protected/lab/gentoo-transactions/' + transaction, True)
    with os.fdopen(os.open(root_path(root/'guard'), os.O_RDWR | os.O_NOFOLLOW), 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(root/'claim.json').read_bytes())
        if claim.get('transaction') != transaction or claim.get('lock') != owner or claim.get('action') != 'prepare':
            raise ValueError('native Gentoo lifecycle differs from its immutable preparation claim')
        candidate = claim['candidate']
        validate_files(candidate['files'])
        reference = root_path('/srv/build/lurker/protected/gentoo-candidates', True) / transaction
        previous = root/'actions'/attempt
        if (action == 'restore' and (previous/'result.json').exists()
                and load_json(root_path(root/'state.json').read_bytes())['stage'] == 'restored'):
            result = load_json(root_path(previous/'result.json').read_bytes())
            if (load_json(root_path(previous/'request.json').read_bytes()) != data
                    or result['attempt'] != attempt or result['action'] != action or result['sha256'] != candidate['sha256']):
                raise ValueError('The Gentoo restore request changed')
            return retire_gentoo(root, reference, result)
        root_path(reference, True)
        package = root_path(reference/'candidate.gentoo.tar.gz')
        prepared = load_json(root_path(root/'prepared.json').read_bytes())
        marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
        if (prepared.get('ready') is not True or prepared.get('transaction') != transaction or prepared.get('candidate') != str(package)
                or prepared.get('sha256') != candidate['sha256']
                or reference_inventory(reference) != load_json(root_path(root/'reference.json').read_bytes())
                or load_json(root_path(reference/'owner.json').read_bytes()) != marker
                or package.stat().st_size != candidate['bytes'] or sha256_file(package) != candidate['sha256']):
            raise ValueError('native Gentoo lifecycle lost its protected artifact or preparation binding')
        root_path('/var/db/pkg', True)
        selected = load_json(root_path(root/'selected.json').read_bytes())
        audit = load_json(root_path(root/'package-audit.json').read_bytes())
        if audit.get('valid') is not True or audit.get('sha256') != candidate['sha256'] or audit.get('files') != candidate['files']:
            raise ValueError('native Gentoo transaction lost its protected full package audit')
        master = prepared.get('gentoo_repository')
        public = ['/usr/lib/lurker', *sorted('/' + name for name in PUBLIC)]
        category = Path('/var/db/pkg/app-crypt')
        expected_path = category/('lurker-' + candidate['version'])
        expected_registration = 'app-crypt/lurker-' + candidate['version'] + '\n'

        def snapshot(journal, label, admit=False):
            check_owner()
            if selected_packages() != selected:
                raise ValueError('Portage selected-package state differs from its initial snapshot')
            query = native_query(journal, label + '-registration', portage_command(root, reference, 'portageq', ['match', '/', 'app-crypt/lurker'], master=master), timeout=30, limit=1024**2)
            registered = {'exit': query['exit'], 'stdout': Path(query['stdout']['path']).read_text(),
                          'stderr': Path(query['stderr']['path']).read_text()}
            registrations = sorted(str(path) for path in category.glob('lurker-*'))
            absent_registration = registered == {'exit': 0, 'stdout': '', 'stderr': ''} and not registrations
            same_registration = registered == {'exit': 0, 'stdout': expected_registration, 'stderr': ''} and registrations == [str(expected_path)]
            if not (absent_registration or same_registration):
                raise ValueError('native Gentoo registration is neither absent nor the admitted candidate')
            observed = observe_files(candidate['files'])
            absent = absent_registration and len(observed['missing']) == observed['expected_files'] and not any(os.path.lexists(path) for path in public)
            installed = same_registration and observed['bytes_match'] and observed['admin_owned']
            portage = None
            if installed:
                database = registration_snapshot(expected_path, candidate, audit)
                save_record(journal/(label + '-database.json'), database)
                recorded = root/'installed-reference.json'
                if admit:
                    save_record(recorded, database)
                elif not recorded.exists() or load_json(root_path(recorded).read_bytes()) != database:
                    raise ValueError('Portage candidate registration changed after its admitted installation')
                portage = installation_evidence(expected_path, database, audit)
            if not (absent or installed):
                raise ValueError('native Gentoo registration and installed namespace have an unresolved partial state')
            return {'registration': registered, 'files': observed, 'installed': installed, 'absent': absent, 'portage': portage}

        def verify_stage(stage, observation):
            if (stage in {'installed', 'reinstalled'}) != observation['installed']:
                raise ValueError('native Gentoo namespace differs from its recorded lifecycle stage')

        stages = {'prepared', 'installed', 'removed', 'reinstalled', 'restored'}
        actions = root_directory(root/'actions')
        state_path = root/'state.json'
        if not state_path.exists():
            initial = snapshot(root, 'initial-state')
            if not initial['absent']:
                raise ValueError('native Gentoo candidate was installed before its installation intent')
            save_record(state_path, {'schema': 1, 'stage': 'prepared', 'pending': None})
        state = load_json(root_path(state_path).read_bytes())
        fields(state, 'schema stage pending')
        if type(state['schema']) is not int or state['schema'] != 1 or state['stage'] not in stages:
            raise ValueError('native Gentoo lifecycle stage is malformed')
        if state['pending'] is not None:
            pending = state['pending']
            fields(pending, 'action attempt')
            if (not isinstance(pending['attempt'], str) or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None
                    or pending['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}):
                raise ValueError('native Gentoo pending action has an invalid identity')
            previous = actions/pending['attempt']
            if not (previous/'result.json').exists():
                raise ValueError('native Gentoo action is unresolved; retain its original process and intent')
            request = load_json(root_path(previous/'request.json').read_bytes())
            terminal = load_json(root_path(previous/'result.json').read_bytes())
            if (request.get('lock') != owner or request.get('transaction') != transaction or request.get('action') != pending['action']
                    or terminal.get('transaction') != transaction or terminal.get('action') != pending['action']
                    or terminal.get('attempt') != pending['attempt'] or terminal.get('stage') not in stages
                    or type(terminal.get('exit')) is not int):
                raise ValueError('native Gentoo terminal result does not complete its pending action')
            verify_stage(terminal['stage'], snapshot(root, 'reconcile-' + attempt))
            state = {'schema': 1, 'stage': terminal['stage'], 'pending': None}
            save_record(state_path, state)
        action_root = actions/attempt
        if action_root.exists():
            if load_json(root_path(action_root/'request.json').read_bytes()) != data:
                raise ValueError('native Gentoo attempt changed its action or owner')
            if not (action_root/'result.json').exists():
                raise ValueError('native Gentoo attempt has no terminal result; do not restart it')
            return retire_gentoo(root, reference, load_json(root_path(action_root/'result.json').read_bytes()))
        if state['stage'] == 'restored' and action != 'probe':
            raise ValueError('native Gentoo transaction already restored its initial installation')
        if action in {'install', 'remove', 'reinstall'} and state['stage'] != {'install': 'prepared', 'remove': 'installed', 'reinstall': 'removed'}[action]:
            raise ValueError('native Gentoo action is outside its declared lifecycle sequence')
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
            inspected = inspect_gentoo(package, candidate['sha256'], candidate['files'], candidate['version'], candidate['source_commit'],
                                       candidate['architecture'], candidate['glibc_floor'])
            if inspected != audit:
                raise ValueError('Gentoo candidate differs from its original protected audit')
            if reference_inventory(reference) != load_json(root_path(root/'reference.json').read_bytes()):
                raise ValueError('Gentoo sealed repository changed before native installation')
            for index, atom in enumerate(audit['metadata']['dependencies']):
                check_owner()
                dependency = native_query(action_root, 'dependency-' + str(index), portage_command(root, reference, 'portageq', ['has_version', '/', atom], master=master), timeout=30, limit=1024**2)
                code = dependency['exit']
                native_log += Path(dependency['stdout']['path']).read_text() + Path(dependency['stderr']['path']).read_text()
                if code != 0:
                    native_log += 'Missing installed runtime dependency: ' + atom + '\n'
                    break
            if code == 0:
                atom = '=app-crypt/lurker-' + candidate['version'] + '::lurker-local'
                flags = ['--ignore-default-opts', '--ask=n', '--color=n', '--nospinner', '--oneshot', '--nodeps',
                         '--usepkg=n', '--getbinpkg=n', '--buildpkg=n', '--autounmask=n', '--noreplace', '--jobs=1']
                test = native_query(action_root, 'install-test', portage_command(root, reference, 'emerge', [*flags, '--pretend', atom], master=master), timeout=120, limit=1024**2)
                code = test['exit']
                native_log += Path(test['stdout']['path']).read_text() + Path(test['stderr']['path']).read_text()
                if code == 0:
                    check_owner()
                    installed = native_query(action_root, 'install', portage_command(root, reference, 'emerge', [*flags, atom], master=master), timeout=3600, limit=1024**2)
                    code = installed['exit']
                    native_log += Path(installed['stdout']['path']).read_text() + Path(installed['stderr']['path']).read_text()
            after = snapshot(action_root, 'after', admit=True)
            if after['installed']:
                next_stage = 'installed' if action == 'install' else 'reinstalled'
            elif code == 0:
                raise ValueError('successful native Gentoo installation did not publish its admitted payload')
        else:
            if before['installed']:
                check_owner()
                atom = '=app-crypt/lurker-' + candidate['version'] + '::lurker-local'
                removed = native_query(action_root, 'erase', portage_command(root, reference, 'emerge', ['--ignore-default-opts', '--ask=n', '--color=n', '--nospinner', '--deselect=n', '--unmerge', atom], master=master), timeout=3600, limit=1024**2)
                code = removed['exit']
                native_log = Path(removed['stdout']['path']).read_text() + Path(removed['stderr']['path']).read_text()
            after = snapshot(action_root, 'after')
            if after['absent']:
                next_stage = 'removed' if action == 'remove' else 'restored'
            elif code == 0:
                raise ValueError('successful native Gentoo removal did not restore namespace absence')
        check_owner()
        verify_stage(next_stage, after)
        result = {'schema': 1, 'transaction': transaction, 'action': action, 'attempt': attempt, 'exit': code, 'stage': next_stage,
                  'sha256': candidate['sha256'], 'path': '/usr/lib/lurker/bin/lurker', 'files': after['files'],
                  'candidate_processes': processes, 'initial_restored': after['absent'], 'native_log': native_log[:65536],
                  'portage': after['portage']}
        save_record(action_root/'result.json', result)
        save_record(state_path, {'schema': 1, 'stage': next_stage, 'pending': None})
        return retire_gentoo(root, reference, result)


MUTATION_SOURCE = AUDITOR_SOURCE + '\n' + '\n'.join(inspect.getsource(function) for function in (
    observe_files, active_references, registration_snapshot, installation_evidence, retire_gentoo, mutate_gentoo))
ROOT_MUTATE = MUTATION_SOURCE + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('native Gentoo lifecycle exceeds its bounded protocol')
 result=mutate_gentoo(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
