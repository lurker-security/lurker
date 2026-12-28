"""Complete a proven terminal Portage installation without repeating its command."""

import inspect

from .gentoo_program import AUDITOR_SOURCE
from .gentoo_state import installation_evidence, registration_snapshot
from .installed_files import observe_files
from lurker_lab.suites.linux.linux_processes import active_references


def reconcile_installation(data):
    import fcntl
    import os

    fields(data, 'schema action transaction reconciliation lock')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] != 'reconcile-installed':
        raise ValueError('invalid Gentoo installation reconciliation request')
    for name in ('transaction', 'reconciliation'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid Gentoo reconciliation identity')
    owner, transaction = data['lock'], data['transaction']
    guard_owner(owner)
    root = root_path('/srv/build/lurker/protected/lab/gentoo-transactions/' + transaction, True)
    with os.fdopen(os.open(root_path(root/'guard'), os.O_RDWR | os.O_NOFOLLOW), 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(root/'claim.json').read_bytes())
        if claim.get('lock') != owner or claim.get('transaction') != transaction or claim.get('action') != 'prepare':
            raise ValueError('Gentoo reconciliation differs from its preparation owner')
        journal = root_directory(root/'reconciliations'/data['reconciliation'])
        if (journal/'request.json').exists():
            if load_json(root_path(journal/'request.json').read_bytes()) != data:
                raise ValueError('Gentoo reconciliation changed its immutable request')
            if not (journal/'result.json').exists():
                raise ValueError('Gentoo reconciliation is unresolved; inspect its original intent')
            return load_json(root_path(journal/'result.json').read_bytes())
        save_record(journal/'request.json', data)
        save_record(journal/'intent.json', {'schema': 1, 'worker_pid': os.getpid()})
        state = load_json(root_path(root/'state.json').read_bytes())
        pending = state.get('pending')
        if not isinstance(pending, dict) or pending.get('action') not in {'install', 'reinstall'}:
            raise ValueError('Gentoo reconciliation requires a pending installation')
        fields(pending, 'action attempt')
        if not isinstance(pending['attempt'], str) or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None:
            raise ValueError('Gentoo pending installation has an invalid identity')
        previous = root_path(root/'actions'/pending['attempt'], True)
        request = load_json(root_path(previous/'request.json').read_bytes())
        intent = load_json(root_path(previous/'intent.json').read_bytes())
        if (request.get('lock') != owner or request.get('transaction') != transaction or request.get('attempt') != pending['attempt']
                or request.get('action') != pending['action'] or (previous/'result.json').exists()
                or state.get('stage') != {'install': 'prepared', 'reinstall': 'removed'}[pending['action']]
                or intent.get('stage_before') != state['stage']):
            raise ValueError('Gentoo pending installation is inconsistent or already terminal')
        worker = intent.get('worker_pid')
        if type(worker) is not int or worker <= 0 or Path('/proc', str(worker)).exists():
            raise ValueError('Gentoo original administrator process is not proven absent')
        candidate = claim['candidate']
        validate_files(candidate['files'])
        reference = root_path('/srv/build/lurker/protected/gentoo-candidates/' + transaction, True)
        prepared = load_json(root_path(root/'prepared.json').read_bytes())
        if (prepared.get('ready') is not True or prepared.get('sha256') != candidate['sha256']
                or reference_inventory(reference) != load_json(root_path(root/'reference.json').read_bytes())
                or sha256_file(root_path(reference/'candidate.gentoo.tar.gz')) != candidate['sha256']):
            raise ValueError('Gentoo reconciliation lost its protected candidate reference')
        native = load_json(root_path(previous/'install/result.json').read_bytes())
        process = load_json(root_path(previous/'install/process.json').read_bytes())
        if (native.get('exit') != 0 or native.get('process') != process or type(process.get('pid')) is not int or process['pid'] <= 0
                or process.get('signature_tz') != 'UTC' or not process.get('signature') or Path('/proc', str(process['pid'])).exists()):
            raise ValueError('Gentoo original native installer is not proven successful and absent')
        atom = '=app-crypt/lurker-' + candidate['version'] + '::lurker-local'
        flags = ['--ignore-default-opts', '--ask=n', '--color=n', '--nospinner', '--oneshot', '--nodeps',
                 '--usepkg=n', '--getbinpkg=n', '--buildpkg=n', '--autounmask=n', '--noreplace', '--jobs=1']
        if process.get('argv') != portage_command(root, reference, 'emerge', [*flags, atom], master=prepared.get('gentoo_repository')):
            raise ValueError('Gentoo terminal installer differs from the declared native command')
        for name in ('stdout', 'stderr'):
            path = root_path(previous/'install'/name)
            if native[name].get('path') != str(path) or native[name].get('bytes') != path.stat().st_size or native[name].get('sha256') != sha256_file(path):
                raise ValueError('Gentoo terminal native output differs from its saved result')
        audit = load_json(root_path(root/'package-audit.json').read_bytes())
        if audit.get('valid') is not True or audit.get('sha256') != candidate['sha256'] or audit.get('files') != candidate['files']:
            raise ValueError('Gentoo reconciliation lost its full protected package audit')
        selected = load_json(root_path(root/'selected.json').read_bytes())
        if selected_packages() != selected:
            raise ValueError('Gentoo selected-package state changed after its installation intent')
        category = root_path('/var/db/pkg/app-crypt', True)
        registration = category/('lurker-' + candidate['version'])
        if sorted(category.glob('lurker-*')) != [registration]:
            raise ValueError('Gentoo reconciliation found an ambiguous native registration')
        observed = observe_files(candidate['files'])
        if not observed['bytes_match'] or not observed['admin_owned']:
            raise ValueError('Gentoo reconciliation did not verify the complete installed payload')
        database = registration_snapshot(registration, candidate, audit)
        references = active_references(['/' + name for name in candidate['files']])
        save_record(journal/'database.json', database)
        save_record(journal/'references.json', references)
        if (root/'installed-reference.json').exists():
            save_record(journal/'previous-installed-reference.json', load_json(root_path(root/'installed-reference.json').read_bytes()))
        guard_owner(owner)
        save_record(root/'installed-reference.json', database)
        terminal = {'schema': 1, 'transaction': transaction, 'action': pending['action'], 'attempt': pending['attempt'], 'exit': 0,
                    'stage': 'installed' if pending['action'] == 'install' else 'reinstalled', 'sha256': candidate['sha256'],
                    'path': '/usr/lib/lurker/bin/lurker', 'files': observed, 'candidate_processes': references['processes'],
                    'initial_restored': False, 'native_log': 'Native completion verified by operational reconciliation. Original observer failure is preserved.',
                    'portage': installation_evidence(registration, database, audit),
                    'reconciliation': data['reconciliation']}
        save_record(previous/'result.json', terminal)
        result = {'schema': 1, 'status': 'PASS', 'transaction': transaction, 'reconciliation': data['reconciliation'],
                  'original_action': pending['action'], 'original_attempt': pending['attempt'], 'native_command_repeated': False,
                  'terminal_record_saved': True, 'original_observer_failure_preserved': True}
        save_record(journal/'result.json', result)
        return result


ROOT_RECONCILE = AUDITOR_SOURCE + '\n' + '\n'.join(inspect.getsource(function) for function in (
    registration_snapshot, installation_evidence, observe_files, active_references, reconcile_installation)) + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('Gentoo reconciliation exceeds its bounded protocol')
 result=reconcile_installation(load_json(raw));code=0
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
