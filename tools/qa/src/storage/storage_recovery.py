"""Resume the executor release of an open vault from a verified host report."""

import hashlib
from inspect import getsource
from pathlib import Path

from lurker_lab.common.records import atomic_json, load_json
from ..freebsd.freebsd_crash_recovery import crash_probe, interrupted_worker, release_interrupted_worker
from ..freebsd.freebsd_folder_close import retire_stopped_session
from ..freebsd.freebsd_preferences import close_pending_session
from ..packages.retained_host import run
from ..resources import retained_grant
from .storage_fixture_case import verify_mounted_source
from .storage_payload_case import stopped_before_payload
from .storage_smoke_cleanup import reconcile_storage


def open_grant(target, row, case, work, evidence):
    if not target.grants:
        return None
    recipe = target.recipes[row['recipe_sha256']]
    name, host = row['id'], row['host']
    if recipe['operation'] in {'netbsd-preferences', 'freebsd-preferences'}:
        original = directory_observation(target, case, work, evidence, name, host)
        if original is None:
            return None
        before = evidence(name, 'preferences-storage-before')
        terminal = original['terminal']
    elif (recipe['operation'] in {'cli-storage', 'sqlite-profile'}
            and f'evidence/{work.name}-storage-cleanup.json' in target.bundle.files
            and evidence(name, 'storage-cleanup')['close_attempted'] is False):
        original, terminal = vault_observation(target, case, work, evidence, name, recipe)
        before = evidence(name, 'storage-before')
    else:
        return None
    grant, = target.grants
    package = evidence('B05', 'package-inventory')
    expected_exit = 1 if 'mount' in original and original['mount'] is None else 0
    if (grant['key'] != case['key'] or case['key'] != row['key'] or case['cleanup'] != 'retained' or case['status'] != 'FAIL'
            or package['sha256'] != case['artifact_sha256'] or before['valid'] is not True
            or recipe['cleanup'] != 'release-owned-storage' or terminal['exit'] != expected_exit or terminal['status'] != 'completed'
            or terminal['retained'] is not False or terminal['protocol_valid'] is not True or terminal['terminal_eof'] is not True):
        raise ValueError('The retained grant requires a completed command and the original installation')
    layout = 'pkg' if host in {'dragonflybsd', 'freebsd'} else host
    binary = '/usr/pkg/bin/lurker' if host == 'netbsd' else '/usr/local/bin/lurker'
    installed = dict(path=binary, layout=layout, sha256=package['sha256'], files=package['files'])
    return dict(grant=grant, row=row, recipe=recipe, before=before, installed=installed, owner=target.owner, **original,
                preflight=target.bundle.json('evidence/preflight.json'), identity=target.request['identity'],
                tools=target.request['tools_path'], tools_sha256=target.request['tools_sha256'])


def directory_observation(target, case, work, evidence, name, host):
    labels = [Path(path).stem.partition('-')[2] for path in case['evidence']]
    terminals = [label for label in labels if label.endswith('-terminal')]
    if not terminals or {'cleanup-preferences-close-owned-command', 'cleanup-failed-mount-close-command'} & set(labels):
        return None
    phase = terminals[-1].removesuffix('-terminal')
    terminal = evidence(name, terminals[-1])
    backing_label = phase + '-backing-observation'
    observed = {}
    if backing_label not in labels:
        # A failed observer can leave the first successful mount without a
        # snapshot. Require the original CLI session before obtaining one.
        if (host != 'freebsd' or phase not in {'first', 'write'} or terminal['exit'] != 0
                or terminal['prompts'] != 1 or phase + '-mount-error' not in labels
                or 'preferences-storage-granted' not in labels or phase + '-native-mount' in labels
                or case['steps'][-1]['id'] != phase + '-mount-identified' or case['steps'][-1]['status'] != 'FAIL'
                or evidence(name, phase + '-mount-error')['problem'].startswith('[Errno 6]')):
            return None
        backing_label = 'preferences-prepare-backing-observation'
    elif host == 'freebsd' and terminal['exit'] == 1 and terminal['argv'][1:4] == ['mount', '--method', 'cryptomator']:
        observed['mount'] = None
    elif any(s['id'] == phase + '-mount-identified' and s['status'] == 'PASS' for s in case['steps']):
        mount = evidence(name, phase + ('-native-mount' if phase + '-native-mount' in labels else '-mount'))
        if mount['mountpoint'] != str(work / 'payload/mount'):
            raise ValueError('The directory mount point changed')
        observed['mount'] = mount
    else:
        return None
    transaction = hashlib.sha256((target.owner['token'] + case['key']).encode()).hexdigest()[:32]
    retained = dict(kind=host + '-preferences-backing', transaction=transaction, reason='protocol')
    backing = evidence(name, backing_label)
    if (backing['transaction'] != transaction
            or backing != evidence(name, 'preferences-prepare-backing-observation')
            or evidence(name, 'retained-resources')['resources'] != [retained]):
        raise ValueError('The directory mount or its backing changed')
    if (host == 'freebsd' and name == 'R03' and '/cryptomator/' in case['key'] and phase == 'write'
            and observed.get('mount') is not None and 'fault-worker' in labels):
        observed['crash'] = interrupted_worker(target, case, work, evidence, observed['mount'], terminal, backing)
    return dict(transaction=transaction, directory=backing, phase=phase, terminal=terminal, **observed)


def vault_observation(target, case, work, evidence, name, recipe):
    transaction = hashlib.sha256((target.sha + '/' + case['key']).encode()).hexdigest()[:32]
    cleanup = evidence(name, 'storage-cleanup')
    retained = dict(kind='installed-storage-fixture', transaction=transaction, operation=str(work), reason='protocol')
    if (recipe['parameters']['frontend'] != 'cli' or recipe['parameters']['profile']['source_kind'] != 'file'
            or cleanup['transaction'] != transaction or cleanup['retired'] is not False or cleanup['clean'] is not False):
        raise ValueError('A single retained CLI file vault with no previous close is required')
    observations = [Path(path).stem.partition('-')[2] for path in case['evidence']
                    if '-observe-open-' in path and path.endswith('-observation.json')]
    original = evidence(name, observations[-1]) if observations else {}
    state = original.get('state', {})
    if (state.get('status') != 'open' or state['pending_action'] is not None or state['next_phase'] not in range(3)
            or original['claim']['transaction'] != transaction or original['claim']['lock'] != target.owner):
        raise ValueError('The recorded mount does not belong to the original grant')
    phase = ('write', 'append', 'verify')[state['next_phase']]
    worker = None
    resources = evidence(name, 'retained-resources')['resources']
    if resources != [retained]:
        label = f'mounted-{phase}-worker'
        stopped = dict(kind='storage-payload-protocol', reason='protocol', operation=str(work / label))
        log = f'logs/{work.name}-{label}.txt'
        if resources != [stopped, retained] or case['steps'][-1]['log'] != log:
            raise ValueError('A second resource prevents vault release')
        command = evidence(name, label + '-command')
        data = target.bundle.read(log)
        if not stopped_before_payload(load_json(data), command, phase, state['current_chain'], target.identity.uid):
            raise ValueError('The original workload is unresolved')
        worker = dict(command=command, log_sha256=hashlib.sha256(data).hexdigest())
    return dict(transaction=transaction, original=original, worker=worker), evidence(name, 'open-' + phase + '-terminal')


def resume_directory(request, work, record, case, identity, inputs, intent):
    import os
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences
    from lurker_lab.suites.netbsd.netbsd_preferences import NetBSDPreferences
    from lurker_lab.suites.resources import directory_id

    grant, phase = record['directory'], request['phase']
    adapter = {'NetBSD': NetBSDPreferences, 'FreeBSD': FreeBSDPreferences}[identity.system]
    fixture = adapter(case, inputs, identity, {'installed': request['installed']}, request['owner'])
    fixture.point = work / 'payload/mount'
    fixture.backing = request['directory']
    fixture.vault = Path(fixture.backing['directory']['path']) / 'vault'
    fixture.underlay, fixture.cipher, fixture.original_mount = grant['underlay'], grant['cipher'], grant.get('mount')
    fixture.processes = grant.get('processes', ())
    terminal = request['terminal']
    fixture.reopen = '--method' not in terminal['argv']
    if (fixture.transaction != grant['transaction'] or fixture.transaction != request['transaction']
            or grant['backend'] != fixture.backend or grant['filesystem'] != fixture.filesystem
            or grant['backing'] != fixture.backing['directory'] or grant['mountpoint'] != str(fixture.point)
            or directory_id(fixture.point.parent) != record['trees']['payload']
            or os.path.lexists(work / (phase + '-close-exit')) or os.path.lexists(work / 'cleanup-preferences-close-owned')
            or terminal['argv'] != fixture.cli_argv('mount', [fixture.vault, fixture.point])
            or load_json(bounded_regular_file(work / phase / 'observation.json', 4 * 1024 * 1024)) != terminal
            or fixture.backing_action('observe', 'release-backing') != fixture.backing
            or ('mount' in grant) != ('mount' in request) or grant.get('mount') != request.get('mount')):
        raise ValueError('The original directory grant changed')
    if 'crash' in request:
        if load_json(bounded_regular_file(work / 'fault-close-cli/result.json', 65536)) != request['crash']['command']:
            raise ValueError('The interrupted close command changed.')
        release_interrupted_worker(fixture, grant, request['crash'], intent)
    elif 'mount' not in grant:
        from lurker_lab.suites.bsd.bsd_process_exit import bsd_process_matches
        from lurker_lab.suites.directories.worker_loss import bound_worker_session
        from lurker_lab.suites.schema import timestamp
        from lurker_lab.suites.storage.storage_inventory import directory_runtime

        if (identity.system != 'FreeBSD' or 'processes' in grant or phase not in {'first', 'write'}
                or terminal['exit'] != 0 or terminal['prompts'] != 1 or not fixture.mounted()):
            raise ValueError('The first directory mount is unresolved')
        args = (directory_runtime(), identity.uid, fixture.vault, fixture.point, fixture.backend, fixture.cipher)
        binding = bound_worker_session(*args)
        created_ms = int(binding['name'].rsplit('-', 1)[1]) // 1_000_000
        start_ms, end_ms = (round(timestamp(terminal[key]).timestamp() * 1000) for key in ('started', 'ended'))
        if (not binding['name'].startswith(f"session-{terminal['process']['pid']}-")
                or not start_ms <= created_ms <= end_ms):
            raise ValueError('The session does not belong to the original CLI command')
        fixture.original_mount = fixture.observe_mount()
        if bound_worker_session(*args) != binding:
            raise ValueError('The session changed during mount verification')
        worker, monitor = binding['worker'], binding['monitor']
        child = fixture.probe.process(worker['pid'])
        if (not bsd_process_matches(worker, child, identity.uid)
                or not bsd_process_matches(monitor, fixture.probe.process(monitor['pid']), identity.uid)
                or child['ppid'] != monitor['pid']):
            raise ValueError('The kernel did not confirm the original directory processes')
        fixture.processes = [worker['pid'], monitor['pid']]
        intent.mkdir(mode=0o700)
    elif grant['mount'] is None:
        if (identity.system != 'FreeBSD' or terminal['exit'] != 1 or not close_pending_session(fixture, intent, terminal)
                or fixture.mounted() or fixture.session_remains()):
            raise ValueError('The pending folder session is unresolved')
    elif (fixture.observe_mount() != grant['mount'] or not grant['processes']
          or fixture.adapter.directory_processes(fixture.vault, fixture.point, fixture.backend, fixture.cipher)
          != grant['processes']):
        raise ValueError('The current directory session differs from the grant')
    else:
        intent.mkdir(mode=0o700)
    if fixture.cleanup(request['before']) != (True, True):
        raise ValueError('The directory mount or its backing remains')


def resume_release(request):
    from datetime import timedelta
    import os
    from tempfile import mkdtemp
    from types import SimpleNamespace
    from lurker_lab.common.commands import utc_now, utc_text
    from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json
    from lurker_lab.common.transport.ssh import Identity
    from lurker_lab.suites.cases import Case
    from lurker_lab.suites.resources import commands_closed, directory_id

    grant, transaction = request['grant'], request['transaction']
    work, record = retained_grant(**grant)
    proof = dict(sha256=grant['sha256'], transaction=transaction, retired=True)
    intent = work / 'release-storage'
    if os.path.lexists(intent):
        directory_id(intent)
        if os.path.lexists(intent / 'proof.json'):
            if load_json(bounded_regular_file(intent / 'proof.json', 1024)) != proof:
                raise ValueError('The release proof changed')
            return proof
        # A failed normal close cannot repeat. Only the stopped journal can remain.
        previous = list(work.glob('release-*/work/' + work.name))
        if ('mount' not in request or request['mount'] is not None or any(intent.iterdir()) or not previous
                or not all(commands_closed(path) for path in previous)):
            raise ValueError('A previous cleanup close is unresolved')
    identity = Identity(**request['identity'])
    inputs = SimpleNamespace(tools=request['preflight']['selected'], environment=request['preflight']['environment'],
                             tools_archive=Path(request['tools']), tools_sha256=request['tools_sha256'])
    root = Path(mkdtemp(prefix='release-', dir=work))
    plan = dict(round=request['owner']['operation'], deadline=utc_text(utc_now() + timedelta(minutes=7)))
    case = Case(plan, request['row'], request['recipe'], grant['plan_sha256'], root / 'facts', root / 'work')
    release = resume_directory if 'directory' in request else resume_vault
    release(request, work, record, case, identity, inputs, intent)
    if not commands_closed(case.work):
        raise ValueError('A release command did not finish')
    atomic_json(intent / 'proof.json', proof)
    return proof


def resume_vault(request, work, record, case, identity, inputs, intent):
    import os
    from types import SimpleNamespace
    from lurker_lab.common.records import bounded_regular_file, load_json
    from lurker_lab.suites.packages.installed import private_environment
    from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
    from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
    from lurker_lab.suites.storage.storage_smoke import DragonFlyStorageFixture, NetBSDStorageFixture, OpenBSDStorageFixture
    from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke

    storage, original = record['storage'], request['original']
    owner, transaction = request['owner'], request['transaction']
    if (storage['transaction'] != transaction or storage['observed'] is not True or storage['retired'] is not False
            or storage['status'] != 'open' or storage['next_phase'] != original['state']['next_phase']):
        raise ValueError('The private storage grant changed')
    phase = ('write', 'append', 'verify')[storage['next_phase']]
    if any(os.path.lexists(work / (prefix + phase)) for prefix in ('close-', 'cleanup-close-')):
        raise ValueError('An earlier close prevents another attempt')
    if request.get('worker'):
        worker = work / f'mounted-{phase}-worker'
        if (os.path.lexists(work / f'mounted-{phase}' / phase)
                or load_json(bounded_regular_file(worker / 'result.json', 1024 * 1024)) != request['worker']['command']
                or hashlib.sha256(bounded_regular_file(worker / 'observed.log', 1024 * 1024)).hexdigest()
                != request['worker']['log_sha256']):
            raise ValueError('The stopped worker changed or started a workload')
    env = private_environment(case, inputs)
    frontend = CliStorageFrontend(case, inputs, identity, {'installed': request['installed']}, env, owner=owner)
    adapter = {'FreeBSD': FreeBSDStorageFixture, 'OpenBSD': OpenBSDStorageFixture,
               'DragonFly': DragonFlyStorageFixture, 'NetBSD': NetBSDStorageFixture}
    fixture = adapter[identity.system](case, inputs, identity, env, owner)
    fixture.sequence = storage['sequence']
    if fixture.transaction != transaction or fixture.call('inspect', cleanup=True) != original:
        raise ValueError('The native fixture changed after the original observation')
    reconcile_storage(SimpleNamespace(work=work), fixture, frontend, netbsd_probe=request.get('netbsd_probe'))
    if fixture.state['status'] != 'open' or not frontend.binding:
        raise ValueError('The original open cannot authorize a close')
    intent.mkdir(mode=0o700)
    result = cleanup_storage_smoke(case, inputs, identity, env, frontend, fixture, request['before'])
    if not result['clean'] or not result['close_completed']:
        raise ValueError('Storage release is incomplete')


def release_program():
    return '\n'.join(('''import hashlib, json, os, sys
from pathlib import Path
request = json.load(sys.stdin)
tools = Path(request['tools'])
if tools.is_symlink() or hashlib.sha256(tools.read_bytes()).hexdigest() != request['tools_sha256']:
    raise ValueError('The original tools changed')
sys.path.insert(0, str(tools))
from lurker_lab.common.records import bounded_regular_file, json_bytes, load_json
from lurker_lab.suites.resources import TREES, commands_closed, directory_id
from lurker_lab.suites.storage.storage_commands import STORAGE_COMMANDS
from lurker_lab.suites.storage.storage_smoke_cleanup import completed_command
''', getsource(retained_grant), getsource(verify_mounted_source), getsource(reconcile_storage),
                      getsource(retire_stopped_session), getsource(close_pending_session),
                      getsource(crash_probe), getsource(release_interrupted_worker),
                      getsource(resume_directory), getsource(resume_vault), getsource(resume_release),
                      'print(json.dumps(resume_release(request)))'))


def release_open_grant(target, request):
    from ..netbsd.netbsd_cgd_chain import CGD_REFUSE_FILESYSTEMS

    # The retained archive can predate the detached CGD observation.
    claim = request.get('original', {}).get('claim', {})
    if target.identity.system == 'NetBSD' and claim.get('filesystem') in CGD_REFUSE_FILESYSTEMS:
        from ..netbsd.netbsd_storage_fixture import administrator_netbsd_fixture_source
        request = dict(request, netbsd_probe=administrator_netbsd_fixture_source())
    proof = run(target, target.request['python'], release_program(), request, timeout=480)
    if proof != dict(sha256=request['grant']['sha256'], transaction=request['transaction'], retired=True):
        raise ValueError('The storage release proof differs from the original grant')
    atomic_json(target.output / 'storage-release.json', proof)
