"""Fixed install, removal and restoration of one owned Mac app copy."""

import inspect

from .macos_fixed import BASE_SOURCE
from .macos_processes import app_references


def global_baseline(initial, current, prefix, recovery_boot):
    from pathlib import Path

    if initial == current:
        return initial
    if recovery_boot is None:
        raise ValueError('existing Mac application or global command state changed')
    # An independent installation can change between boots. Recovery owns
    # only its private transaction. Preserve the entire current global tree.
    for path, observation in current['paths'].items():
        if observation['kind'] == 'symlink' and Path(path).resolve().is_relative_to(prefix):
            raise ValueError('A global Mac command uses the private test application.')
    return current


def mutate_mac(data, *, recovery_boot=None):
    import fcntl
    import hashlib
    import os
    from pathlib import Path
    import pwd
    import re
    import shutil
    import stat

    fields(data, 'schema action attempt transaction lock')
    if type(data['schema']) is not int or data['schema'] != 1 or data['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}:
        raise ValueError('invalid Mac application mutation schema or action')
    for name in ('transaction', 'attempt'):
        if not isinstance(data[name], str) or re.fullmatch('[a-f0-9]{32}', data[name]) is None:
            raise ValueError('invalid Mac application transaction or attempt identity')
    owner, transaction, action, attempt = data['lock'], data['transaction'], data['action'], data['attempt']
    if recovery_boot is not None and action not in {'probe', 'restore'}:
        raise ValueError('Recovery can only check or restore an installation.')
    guard_owner(owner, recovery_boot=recovery_boot)
    root = trusted_path('/opt/srv/build/lurker/protected/lab/macos-app-transactions/' + transaction, True)
    descriptor = os.open(trusted_path(root / 'guard'), os.O_RDWR | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'a+b') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(trusted_path(root / 'claim.json').read_bytes())
        if claim['transaction'] != transaction or claim['lock'] != owner or claim['action'] != 'prepare':
            raise ValueError('Mac application action differs from its immutable preparation owner')
        prepared = load_json(trusted_path(root / 'prepared.json').read_bytes())
        candidate = claim['candidate']
        validate_app_files(candidate['files'])
        prefix = Path('/opt/srv/build/lurker/protected/macos-apps') / transaction
        reference = Path('/opt/srv/build/lurker/protected/macos-app-inputs') / transaction
        app, original = prefix / 'Lurker.app', reference / 'Lurker.app'
        home = pwd.getpwuid(owner['uid']).pw_dir
        if (prepared.get('ready') is not True or prepared['transaction'] != transaction
                or prepared['prefix'] != str(prefix) or prepared['reference'] != str(original) or prepared['home'] != home):
            raise ValueError('Mac application action lacks its protected native preparation')
        expected_marker = {'transaction': transaction, 'artifact_sha256': candidate['sha256'], 'source_commit': candidate['source_commit']}
        reference_marker = {'transaction': transaction, 'artifact_sha256': candidate['sha256'], 'files': candidate['files']}
        if load_json(trusted_path(reference / 'owner.json').read_bytes()) != reference_marker:
            raise ValueError('protected Mac app reference lost its artifact ownership record')
        trusted_path(original, True)
        baseline = global_baseline(prepared['initial']['globals'], global_installation(home), prefix, recovery_boot)
        global_sha = hashlib.sha256((json.dumps(baseline, sort_keys=True, ensure_ascii=False, indent=2) + '\n').encode()).hexdigest()

        def installed():
            if not os.path.lexists(prefix):
                return None
            trusted_path(prefix, True)
            if set(os.listdir(prefix)) != {'owner.json', 'Lurker.app'}:
                raise ValueError('owned Mac application namespace has unexpected entries')
            marker = trusted_path(prefix / 'owner.json')
            if stat.S_IMODE(marker.stat().st_mode) != 0o600 or load_json(marker.read_bytes()) != expected_marker:
                raise ValueError('owned Mac application marker changed')
            observed = observe_app_files(trusted_path(app, True), candidate['files'])
            if not observed['bytes_match'] or not observed['admin_owned']:
                raise ValueError('owned Mac application bytes, links or permissions changed')
            return observed

        def verify_stage(stage):
            observed = installed()
            if (stage in {'installed', 'reinstalled'}) != (observed is not None):
                raise ValueError('owned Mac application no longer matches its transaction stage')
            return observed

        actions = trusted_directory(root / 'actions', 0o700)
        state_path = root / 'state.json'
        if not state_path.exists():
            if os.path.lexists(prefix):
                raise ValueError('Mac application namespace was populated before its installation intent')
            save_record(state_path, {'schema': 1, 'stage': 'prepared', 'pending': None})
        state = load_json(trusted_path(state_path).read_bytes())
        fields(state, 'schema stage pending')
        if type(state['schema']) is not int or state['schema'] != 1 or state['stage'] not in {'prepared', 'installed', 'removed', 'reinstalled', 'restored'}:
            raise ValueError('Mac application transaction has an invalid stage')
        if state['pending'] is not None:
            pending = state['pending']
            fields(pending, 'action attempt')
            if (not isinstance(pending['attempt'], str) or re.fullmatch('[a-f0-9]{32}', pending['attempt']) is None
                    or pending['action'] not in {'install', 'probe', 'remove', 'reinstall', 'restore'}):
                raise ValueError('Mac application pending action is malformed')
            old = actions / pending['attempt']
            if not (old / 'result.json').exists():
                raise ValueError('Mac application action remains unresolved; retain its original process and intent')
            request = load_json(trusted_path(old / 'request.json').read_bytes())
            terminal = load_json(trusted_path(old / 'result.json').read_bytes())
            if (request['lock'] != owner or request['transaction'] != transaction or request['action'] != pending['action']
                    or terminal['transaction'] != transaction or terminal['action'] != pending['action'] or terminal['attempt'] != pending['attempt']
                    or terminal['stage'] not in {'prepared', 'installed', 'removed', 'reinstalled', 'restored'}
                    or type(terminal['exit']) is not int or terminal['exit'] not in {0, 75}):
                raise ValueError('Mac application terminal result does not complete its pending intent')
            verify_stage(terminal['stage'])
            state = {'schema': 1, 'stage': terminal['stage'], 'pending': None}
            save_record(state_path, state)
        action_root = actions / attempt
        if action_root.exists():
            if load_json(trusted_path(action_root / 'request.json').read_bytes()) != data:
                raise ValueError('Mac application attempt changed its action or owner')
            if not (action_root / 'result.json').exists():
                raise ValueError('Mac application attempt has no terminal result; do not restart it')
            return load_json(trusted_path(action_root / 'result.json').read_bytes())
        observed = verify_stage(state['stage'])
        if action in {'install', 'remove', 'reinstall'} and state['stage'] != {'install': 'prepared', 'remove': 'installed', 'reinstall': 'removed'}[action]:
            raise ValueError('Mac application action is outside its declared lifecycle sequence')
        action_root.mkdir(mode=0o700)
        save_record(action_root / 'request.json', data)
        save_record(action_root / 'intent.json', {'schema': 1, 'worker_pid': os.getpid(), 'stage_before': state['stage']})
        state['pending'] = {'action': action, 'attempt': attempt}
        save_record(state_path, state)
        guard_owner(owner, recovery_boot=recovery_boot)
        processes = []
        if observed is not None:
            query = native_query(action_root, 'live-references', ['/usr/sbin/lsof', '-nP', '-F0pfn', '+D', str(prefix)])
            processes = app_references(query, str(prefix))
        code, next_stage = 0, state['stage']
        if action == 'probe':
            pass
        elif processes:
            code = 75
        elif action in {'install', 'reinstall'}:
            reference_files = observe_app_files(original, candidate['files'])
            if not reference_files['bytes_match'] or not reference_files['admin_owned']:
                raise ValueError('protected Mac application input changed before installation')
            # mkdir provides exclusive publication of this owned private namespace.
            # Expose it to login users only after its complete payload is verified.
            prefix.mkdir(mode=0o700)
            save_record(prefix / 'owner.json', expected_marker)
            copied = native_query(action_root, 'copy-app', ['/usr/bin/ditto', '--norsrc', '--noqtn', '--noacl', '--noextattr', str(original), str(app)], 3600)
            if copied['exit'] != 0:
                raise ValueError('native Mac app copy did not complete')
            observed = installed()
            signed = native_query(action_root, 'verify-app', ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], 600)
            if signed['exit'] != 0:
                raise ValueError('installed Mac app failed native code-signature verification')
            guard_owner(owner, recovery_boot=recovery_boot)
            if global_installation(home) != baseline:
                raise ValueError('existing Mac installation changed during protected app installation')
            prefix.chmod(0o755)
            next_stage = 'installed' if action == 'install' else 'reinstalled'
        elif action in {'remove', 'restore'}:
            if observed is not None:
                # Recheck bytes immediately before deleting only this root-owned,
                # inventoried namespace. Never touch global application paths.
                installed()
                guard_owner(owner, recovery_boot=recovery_boot)
                if recovery_boot is not None and global_installation(home) != baseline:
                    raise ValueError('The global Mac installation changed during recovery.')
                shutil.rmtree(prefix)
            if os.path.lexists(prefix):
                raise ValueError('owned Mac application prefix remains after removal')
            observed = None
            next_stage = 'removed' if action == 'remove' else 'restored'
        guard_owner(owner, recovery_boot=recovery_boot)
        if global_installation(home) != baseline:
            raise ValueError('existing Mac installation changed during the application lifecycle')
        observed = verify_stage(next_stage)
        result = {'schema': 1, 'transaction': transaction, 'action': action, 'attempt': attempt, 'exit': code, 'stage': next_stage,
                  'prefix': str(prefix), 'path': str(app / 'Contents/MacOS/lurker'), 'sha256': candidate['sha256'],
                  'files': observed, 'candidate_processes': processes, 'initial_restored': observed is None,
                  'global_installation_sha256': global_sha}
        # The terminal result is the commit record. If only the state pointer is
        # interrupted, the next owner verifies the payload and completes it.
        save_record(action_root / 'result.json', result)
        save_record(state_path, {'schema': 1, 'stage': next_stage, 'pending': None})
        return result


MUTATION_SOURCE = BASE_SOURCE + '\n' + '\n'.join(
    inspect.getsource(function) for function in (app_references, global_baseline, mutate_mac))
ROOT_MUTATE = MUTATION_SOURCE + '''
import sys
try:
 raw=sys.stdin.buffer.read(2*1024**2+1)
 if len(raw)>2*1024**2:raise ValueError('Mac lifecycle input exceeds its bounded protocol')
 result=mutate_mac(load_json(raw));code=0
except MacNativeTimeout as error:
 result={'schema':1,'timed_out':True,'retained':error.activity};code=124
except Exception as error:
 result={'schema':1,'uncertain':True,'error':str(error)};code=1
print(json.dumps(result,sort_keys=True),flush=True)
raise SystemExit(code)
'''
