"""Run journaled NetBSD package actions under one immutable machine owner."""

import inspect

from lurker_lab.suites.packages.installed_files import observe_files
from lurker_lab.suites.bsd.bsd_directories import retire_private_directories
from .netbsd_database import inspect_database
from .netbsd_native import configuration_text, retire_directories
from .netbsd_processes import active_references
from .netbsd_program import AUDITOR_SOURCE
from .netbsd_state import installed_state


def mutate_netbsd(data):
    import fcntl
    import os

    fields(data, 'schema action attempt transaction lock')
    allowed = {'install', 'probe', 'remove', 'reinstall', 'restore'}
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] not in allowed:
        raise ValueError('invalid native NetBSD lifecycle schema or action')
    for name in ('transaction', 'attempt'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid native NetBSD transaction or attempt identity')
    owner, transaction, action, attempt = data['lock'], data['transaction'], data['action'], data['attempt']
    allow_confirmed_reboot = action in {'probe', 'restore'}
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
    after_reboot = allow_confirmed_reboot and boot_identity() != owner['boot']
    os.umask(0o022)
    root = root_path('/srv/build/lurker/protected/lab/netbsd-transactions/' + transaction, True)
    with os.fdopen(os.open(root_path(root/'guard', single=True), os.O_RDWR | os.O_NOFOLLOW), 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(root/'claim.json', single=True).read_bytes())
        if claim.get('transaction') != transaction or claim.get('lock') != owner or claim.get('action') != 'prepare':
            raise ValueError('NetBSD lifecycle differs from its immutable preparation claim')
        candidate = claim['candidate']
        validate_bsd_files(candidate['files'], PREFIX)
        reference = root_path('/srv/build/lurker/protected/netbsd-candidates/' + transaction, True)
        package = root_path(reference/'candidate.tgz', single=True)
        prepared = load_json(root_path(root/'prepared.json', single=True).read_bytes())
        marker = {'transaction': transaction, 'sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
        if (prepared.get('ready') is not True or prepared.get('transaction') != transaction or prepared.get('candidate') != str(package)
                or prepared.get('sha256') != candidate['sha256'] or set(os.listdir(reference)) != {'candidate.tgz', 'owner.json'}
                or load_json(root_path(reference/'owner.json', single=True).read_bytes()) != marker
                or package.stat().st_size != candidate['bytes'] or sha256_file(package) != candidate['sha256']):
            raise ValueError('NetBSD lifecycle lost its protected artifact or preparation binding')
        configuration = root_path(root/'pkg_install.conf', single=True)
        if configuration.read_text() != configuration_text(candidate['native']):
            raise ValueError('NetBSD transaction package configuration changed')
        audited = load_json(root_path(root/'package-audit.json', single=True).read_bytes())
        if audited.get('valid') is not True or audited.get('sha256') != candidate['sha256'] or audited.get('files') != candidate['files']:
            raise ValueError('NetBSD lifecycle lost its protected full package audit')
        for value in NATIVE_TOOLS:
            if sha256_file(root_path(value)) != digest(candidate['native']['native_tools'][value]):
                raise ValueError('NetBSD native package tool changed after preparation')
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
            guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
            return installed_state(candidate, audited, query)

        def verify_stage(stage, observation):
            if (stage in {'installed', 'reinstalled'}) != observation['installed']:
                raise ValueError('NetBSD installed namespace differs from its recorded lifecycle stage')
            if observation['installed']:
                proof = load_json(root_path(proof_path, single=True).read_bytes())
                fields(proof, 'schema transaction sha256 registration directories')
                if (proof['schema'] != 1 or proof['transaction'] != transaction or proof['sha256'] != candidate['sha256']
                        or proof['registration'] != observation['registration'] or proof['directories'] != observation['directories']):
                    raise ValueError('NetBSD installed registration or private directory identities changed after installation')

        if not state_path.exists():
            if after_reboot:
                raise ValueError('NetBSD reboot requires an existing native package transaction')
            save_record(state_path, {'schema': 1, 'stage': 'prepared', 'pending': None})
        state = load_json(root_path(state_path, single=True).read_bytes())
        fields(state, 'schema stage pending')
        if type(state['schema']) is not int or state['schema'] != 1 or state['stage'] not in stages:
            raise ValueError('NetBSD lifecycle stage is malformed')
        if after_reboot and state['stage'] not in {'installed', 'reinstalled', 'restored'}:
            raise ValueError('NetBSD reboot requires the original installed package stage')
        if state['pending'] is not None:
            pending = state['pending']
            fields(pending, 'action attempt')
            if (pending['action'] not in allowed or not isinstance(pending['attempt'], str)
                    or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None):
                raise ValueError('NetBSD pending action has an invalid identity')
            previous = actions/pending['attempt']
            if not (previous/'result.json').exists():
                raise ValueError('NetBSD action is unresolved; retain its original worker, native process and intent')
            request = load_json(root_path(previous/'request.json', single=True).read_bytes())
            terminal = load_json(root_path(previous/'result.json', single=True).read_bytes())
            if (request.get('lock') != owner or request.get('transaction') != transaction or request.get('action') != pending['action']
                    or request.get('attempt') != pending['attempt'] or terminal.get('transaction') != transaction
                    or terminal.get('attempt') != pending['attempt'] or terminal.get('action') != pending['action']
                    or terminal.get('sha256') != candidate['sha256'] or terminal.get('stage') not in stages
                    or type(terminal.get('exit')) is not int):
                raise ValueError('NetBSD terminal result does not complete its original pending action')
            journal = root_directory(root/'reconciliations')/attempt
            journal.mkdir(mode=0o700)
            verify_stage(terminal['stage'], snapshot())
            state = {'schema': 1, 'stage': terminal['stage'], 'pending': None}
            save_record(state_path, state)
        action_root = actions/attempt
        if action_root.exists():
            if load_json(root_path(action_root/'request.json', single=True).read_bytes()) != data:
                raise ValueError('NetBSD attempt changed its action or owner')
            if not (action_root/'result.json').exists():
                raise ValueError('NetBSD attempt has no terminal result; do not restart it')
            return load_json(root_path(action_root/'result.json', single=True).read_bytes())
        if state['stage'] == 'restored' and action != 'probe':
            raise ValueError('NetBSD transaction already restored its initial installation')
        if action in {'install', 'remove', 'reinstall'} and state['stage'] != {'install': 'prepared', 'remove': 'installed', 'reinstall': 'removed'}[action]:
            raise ValueError('NetBSD action is outside its declared lifecycle sequence')
        action_root.mkdir(mode=0o700)
        journal = action_root
        save_record(action_root/'request.json', data)
        save_record(action_root/'intent.json', {'schema': 1, 'worker_pid': os.getpid(), 'stage_before': state['stage']})
        save_record(state_path, {'schema': 1, 'stage': state['stage'], 'pending': {'action': action, 'attempt': attempt}})
        verify_context(candidate['native'], query)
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
            fresh = inspect_netbsd(package, candidate['sha256'], candidate['files'], candidate['version'], candidate['release'],
                                   candidate['architecture'], candidate['pkgtools_version'], candidate['dependencies'])
            if fresh != audited:
                raise ValueError('NetBSD protected archive audit changed before installation')
            verify_context(candidate['native'], query)
            guard_owner(owner)
            installed = query(['/usr/sbin/pkg_add', '-C', str(configuration), '-K', candidate['native']['database'], str(package)], timeout=3600)
            code, native_log = installed['exit'], installed['stdout'] + installed['stderr']
            after = snapshot()
            if after['installed']:
                next_stage = 'installed' if action == 'install' else 'reinstalled'
                save_record(proof_path, {'schema': 1, 'transaction': transaction, 'sha256': candidate['sha256'],
                                         'registration': after['registration'], 'directories': after['directories']})
            elif code == 0:
                raise ValueError('successful NetBSD installation did not publish its admitted payload')
        else:
            if before['installed']:
                guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
                removed = query(['/usr/sbin/pkg_delete', '-K', candidate['native']['database'], 'lurker-'+candidate['version']], timeout=600)
                code, native_log = removed['exit'], removed['stdout'] + removed['stderr']
                if code == 0:
                    retired = retire_directories(before['directories'], candidate['native']['database'], query)
                    save_record(action_root/'retired-directories.json', retired)
            after = snapshot()
            if after['absent']:
                next_stage = 'removed' if action == 'remove' else 'restored'
            elif code == 0:
                raise ValueError('successful NetBSD removal did not restore namespace absence')
        guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
        verify_stage(next_stage, after)
        result = {'schema': 1, 'transaction': transaction, 'action': action, 'attempt': attempt, 'exit': code, 'stage': next_stage,
                  'sha256': candidate['sha256'], 'path': '/usr/pkg/bin/lurker', 'files': after['files'],
                  'candidate_processes': processes, 'initial_restored': after['absent'], 'native_log': native_log[:65536]}
        save_record(action_root/'result.json', result)
        save_record(state_path, {'schema': 1, 'stage': next_stage, 'pending': None})
        return result


FUNCTIONS = (retire_private_directories, observe_files, inspect_database, configuration_text, retire_directories, active_references, installed_state, mutate_netbsd)
ROOT_MUTATE = AUDITOR_SOURCE + '\n' + '\n'.join(inspect.getsource(function) for function in FUNCTIONS) + '''
import sys
try:
 raw=sys.stdin.buffer.read(1024**2+1)
 if len(raw)>1024**2:raise ValueError('NetBSD lifecycle exceeds its bounded protocol')
 result=mutate_netbsd(load_json(raw));code=0
except NativeProbeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
