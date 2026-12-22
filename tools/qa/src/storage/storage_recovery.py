"""Resume the executor release of an open file vault from a verified host report."""

import hashlib
from inspect import getsource
from pathlib import Path

from lurker_lab.common.records import atomic_json, load_json
from ..packages.retained_host import run
from ..resources import retained_grant
from .storage_fixture_case import verify_mounted_source
from .storage_payload_case import stopped_before_payload
from .storage_smoke_cleanup import reconcile_storage


def open_grant(target, row, case, work, evidence):
    if (not target.grants or target.recipes[row['recipe_sha256']]['operation'] not in {'cli-storage', 'sqlite-profile'}
            or f'evidence/{work.name}-storage-cleanup.json' not in target.bundle.files
            or evidence(row['id'], 'storage-cleanup')['close_attempted'] is not False):
        return None
    grant, = target.grants
    recipe = target.recipes[row['recipe_sha256']]
    transaction = hashlib.sha256((target.sha + '/' + row['key']).encode()).hexdigest()[:32]
    name = row['id']
    cleanup = evidence(name, 'storage-cleanup')
    before = evidence(name, 'storage-before')
    package = evidence('B05', 'package-inventory')
    retained = dict(kind='installed-storage-fixture', transaction=transaction, operation=str(work), reason='protocol')
    if (grant['key'] != case['key'] or case['key'] != row['key'] or case['cleanup'] != 'retained' or case['status'] != 'FAIL'
            or package['sha256'] != case['artifact_sha256'] or before['valid'] is not True
            or recipe['cleanup'] != 'release-owned-storage' or recipe['parameters']['frontend'] != 'cli'
            or recipe['parameters']['profile']['source_kind'] != 'file'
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
    terminal = evidence(name, 'open-' + phase + '-terminal')
    if (terminal['exit'] != 0 or terminal['status'] != 'completed' or terminal['retained'] is not False
            or terminal['protocol_valid'] is not True or terminal['terminal_eof'] is not True):
        raise ValueError('The original open did not complete')
    host = row['host']
    layout = 'pkg' if host in {'dragonflybsd', 'freebsd'} else host
    binary = '/usr/pkg/bin/lurker' if host == 'netbsd' else '/usr/local/bin/lurker'
    installed = dict(path=binary, layout=layout, sha256=package['sha256'], files=package['files'])
    return dict(grant=grant, row=row, recipe=recipe, before=before, original=original, installed=installed, worker=worker,
                preflight=target.bundle.json('evidence/preflight.json'), identity=target.request['identity'],
                tools=target.request['tools_path'], tools_sha256=target.request['tools_sha256'])


def resume_release(request):
    from datetime import timedelta
    import os
    from tempfile import mkdtemp
    from types import SimpleNamespace
    from lurker_lab.common.commands import utc_now, utc_text
    from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json
    from lurker_lab.common.transport.ssh import Identity
    from lurker_lab.suites.cases import Case
    from lurker_lab.suites.packages.installed import private_environment
    from lurker_lab.suites.resources import commands_closed, directory_id
    from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
    from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
    from lurker_lab.suites.storage.storage_smoke import DragonFlyStorageFixture, NetBSDStorageFixture, OpenBSDStorageFixture
    from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke

    grant, original = request['grant'], request['original']
    work, record = retained_grant(**grant)
    storage = record['storage']
    owner = original['claim']['lock']
    transaction = original['claim']['transaction']
    if (storage['transaction'] != transaction or storage['observed'] is not True or storage['retired'] is not False
            or storage['status'] != 'open' or storage['next_phase'] != original['state']['next_phase']):
        raise ValueError('The private storage grant changed')
    proof = dict(sha256=grant['sha256'], transaction=transaction, retired=True)
    intent = work / 'release-storage'
    if os.path.lexists(intent):
        directory_id(intent)
        if load_json(bounded_regular_file(intent / 'proof.json', 1024)) != proof:
            raise ValueError('A previous cleanup close is unresolved')
        return proof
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
    identity = Identity(**request['identity'])
    inputs = SimpleNamespace(tools=request['preflight']['selected'], environment=request['preflight']['environment'],
                             tools_archive=Path(request['tools']), tools_sha256=request['tools_sha256'])
    root = Path(mkdtemp(prefix='release-', dir=work))
    plan = dict(round=owner['operation'], deadline=utc_text(utc_now() + timedelta(minutes=7)))
    case = Case(plan, request['row'], request['recipe'], grant['plan_sha256'], root / 'facts', root / 'work')
    env = private_environment(case, inputs)
    frontend = CliStorageFrontend(case, inputs, identity, {'installed': request['installed']}, env, owner=owner)
    adapter = {'FreeBSD': FreeBSDStorageFixture, 'OpenBSD': OpenBSDStorageFixture,
               'DragonFly': DragonFlyStorageFixture, 'NetBSD': NetBSDStorageFixture}
    fixture = adapter[identity.system](case, inputs, identity, env, owner)
    fixture.sequence = storage['sequence']
    if fixture.transaction != transaction or fixture.call('inspect', cleanup=True) != original:
        raise ValueError('The native fixture changed after the original observation')
    reconcile_storage(SimpleNamespace(work=work), fixture, frontend)
    if fixture.state['status'] != 'open' or not frontend.binding:
        raise ValueError('The original open cannot authorize a close')
    intent.mkdir(mode=0o700)
    result = cleanup_storage_smoke(case, inputs, identity, env, frontend, fixture, request['before'])
    if not result['clean'] or not result['close_completed'] or not commands_closed(case.work):
        raise ValueError('Storage release is incomplete')
    atomic_json(intent / 'proof.json', proof)
    return proof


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
                      getsource(resume_release), 'print(json.dumps(resume_release(request)))'))


def release_open_grant(target, request):
    proof = run(target, target.request['python'], release_program(), request, timeout=480)
    if proof != dict(sha256=request['grant']['sha256'], transaction=request['original']['claim']['transaction'], retired=True):
        raise ValueError('The storage release proof differs from the original grant')
    atomic_json(target.output / 'storage-release.json', proof)
