"""Inspect only the previous QA job named by the machine lock."""

from hashlib import sha256
import os
from pathlib import Path
from threading import Lock

from lurker_lab.common.build_temporary import retire_temporary
from lurker_lab.common.inventory import Host
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.recipes.native_inputs import NativeInputs
from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json, read_json
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.common.transport.guest_reboot import owner_record
from lurker_lab.common.transport.jobs import observe_job
from lurker_lab.common.transport.local import LocalTransport
from lurker_lab.common.transport.ssh import Identity
from .abort import stop_requested, worker_request
from .bundles import regular_bytes
from .cases import Case
from .classification import case_path
from .frozen import verify_archive
from .macos.macos_guard import case_directory
from .packages.qa_install import restore_interrupted
from .planning.execution_order import execution_order
from .preflight import worker_environment
from .receipts import receipt
from .resources import commands_closed, release_recorded_trees, stopped_executor


_recovery_locks = {}


def restore_private_job(job, roots, identity, owner, request, frozen, rows, grant, deadline):
    """Run the original B06 separately. Never replace a case receipt."""
    host, plan = identity.host_id, frozen['plan']
    facts = Path(roots['result_root']) / job.name / host / 'facts'
    recipes = frozen['catalog']['recipes']
    progress = read_json(job / 'progress.json')
    count = progress['completed']
    if (not 0 < count < len(rows) - 1 or progress['round'] != job.name or progress['host'] != host
            or progress['current_key'] != rows[count]['key'] or rows[count]['key'] != grant['key']
            or rows[0]['id'] != 'B05' or rows[-1]['id'] != 'B06'
            or recipes[rows[count]['recipe_sha256']]['cleanup'] != 'private-files-removed'):
        raise ValueError('The interrupted case does not match the original worker progress')
    for row in rows[:count]:
        result = load_json(regular_bytes(facts, case_path(row['key'])))
        receipt(result, row, plan, frozen['plan_sha256'], recipes[row['recipe_sha256']]['assertions'],
                exclusion=recipes[row['recipe_sha256']].get('parameters', {}).get('not_applicable'))
        if result['cleanup'] in {'unknown', 'retained'}:
            raise ValueError('An earlier case still owns resources')
        if row['id'] == 'B05':
            admission = result
    prefix = Path(case_path(admission['key'])).stem

    def evidence(name):
        path = f'evidence/{prefix}-{name}.json'
        if path not in admission['evidence']:
            raise ValueError('The installation receipt is incomplete')
        return load_json(regular_bytes(facts, path))

    package, mode = evidence('package-inventory'), evidence('installation-mode')
    if identity.boot != owner['boot'] and mode['mode'] != 'verified-in-place':
        raise ValueError('The previous boot requires native package recovery')
    assignment = load_json(frozen['files']['packages.json'])[host]
    observed = load_json(regular_bytes(facts, 'evidence/preflight.json'))
    temporary = read_json(job / 'temporary.json')
    env = worker_environment(observed['environment'], temporary, job)
    inputs = NativeInputs(job / 'runtime', {}, observed['selected'], env, 1,
                          Path(request['tools_path']), request['tools_sha256'])
    context = dict(identity=identity, inputs=inputs, lock=owner, state={})
    release_recorded_trees(**grant, abandoned=(plan, identity.boot))
    recovery = job / 'recovery'
    row = rows[-1]
    recipe = recipes[row['recipe_sha256']]
    # Only the new cleanup commands use the next round's time limit.
    previous = recovery / 'facts' / case_path(row['key'])
    if os.path.lexists(previous):
        result = load_json(regular_bytes(recovery / 'facts', case_path(row['key'])))
        receipt(result, row, plan, frozen['plan_sha256'], recipe['assertions'])
    else:
        case = Case(plan | {'deadline': deadline}, row, recipe, frozen['plan_sha256'],
                    recovery / 'facts', recovery / 'work', assignment['sha256'])
        result = case.run(lambda current: restore_interrupted(current, context, admission, package, mode))
    if (result['status'] != 'PASS' or result['cleanup'] != 'clean'
            or result['artifact_sha256'] != assignment['sha256']):
        raise ValueError('Package restoration is incomplete')
    removed = retire_temporary(temporary, eligible=True, confirmed_reboot=identity.boot != owner['boot'],
                               temp_root=roots.get('temp_root'))
    if not removed['clean']:
        raise ValueError('The original temporary directory is unresolved')


def settle_job(job, owner, request_sha256, tools_sha256, plan_sha256, deadline):
    """Run as the original login account under the same lock as the worker and its child."""
    from .worker import native_identity

    job = case_directory(job)
    host_id = owner['host_id']
    with collection_lock(job):
        request = worker_request(job, request_sha256, tools_sha256, plan_sha256, host_id)
        host = Host(**request['host'])
        identity = native_identity(host)
        original = Identity(**request['identity'])
        roots = host.resolved_roots(identity.home)
        lock = HostLock(LocalTransport(), identity, request['token'], job.name)
        if (owner != owner_record(original, request['token'], job.name) or lock.inspect() != owner
                or (original.record() | {'boot': identity.boot}) != identity.record()
                or case_directory(qa_directory(roots, job.name)) != job):
            raise ValueError('The previous job belongs to another host or lock')
        state = observe_job(job)
        if state['status'] not in {'terminal', 'stopped'} or state.get('result', {}).get('status') == 'reboot-pending':
            raise ValueError('The previous worker is active, uncertain or waiting for reboot')
        frozen = verify_archive(job / 'inputs')
        plan = frozen['plan']
        if (plan['schema'] != 3 or plan['round'] != job.name or frozen['plan_sha256'] != plan_sha256
                or sha256(frozen['files']['tools.zip']).hexdigest() != tools_sha256
                or load_json(frozen['files']['inventory.json'])['hosts'][host_id] != request['host']):
            raise ValueError('The previous worker inputs changed')
        rows = execution_order([r for r in plan['plan'] if r['host'] == host_id], frozen['catalog']['recipes'])
        worker = read_json(job / 'worker.json')
        grants = []
        for row in rows:
            work = job / 'cases' / Path(case_path(row['key'])).stem
            if not os.path.lexists(work / 'resources.json'):
                continue
            raw = bounded_regular_file(work / 'resources.json', 65536)
            record = load_json(raw)
            if record['phase'] == 'closed':
                continue
            if (record['owner']['key'] != row['key'] or record['owner']['host'] != host_id
                    or record['owner']['plan_sha256'] != plan_sha256 or record['executor_pid'] != worker['pid']
                    or record['boot_id'] != original.boot):
                raise ValueError('The original executor and resource grant differ')
            reason = stopped_executor(record, plan, identity.boot)
            if identity.boot == original.boot and not commands_closed(work):
                raise ValueError('The previous worker has an unresolved command')
            grants.append(dict(job=job, key=row['key'], host=host_id, plan_sha256=plan_sha256,
                               recipe_sha256=row['recipe_sha256'], sha256=sha256(raw).hexdigest()))
        if not grants:
            raise ValueError('No unfinished case grant identifies the previous lock')
        if (state.get('result', {}).get('manifest_sha256')
                or identity.boot != original.boot and stop_requested(job, request)):
            # The existing platform adapters require a verified, collected report.
            return {'action': 'recover', 'round': job.name}
        if len(grants) != 1:
            raise ValueError('The stopped worker has multiple unresolved cases')
        restore_private_job(job, roots, identity, owner, request, frozen, rows, grants[0], deadline)
        if lock.inspect() != owner or native_identity(host) != identity:
            raise ValueError('The host or lock changed during cleanup')
        proof = dict(action='released', round=job.name, host=host_id, reason=reason, sha256=grants[0]['sha256'])
        atomic_json(job / 'recovery/proof.json', proof)
        lock.release()
        atomic_json(job / 'recovery/released.json', proof)
        return proof


def recover_previous(lock, owner, job, deadline, site):
    """Verify the coordinator's saved dispatch before invoking its original worker tools."""
    from .cli import recover_host
    from .packages.retained_host import GRANT_TOOLS, run
    from lurker_lab.common.records import sha256_file

    host = owner['host_id']
    root = qa_directory(site.roots, owner['operation'])
    launch = root / 'launch' / host
    request = read_json(launch / 'request.json')
    dispatch = read_json(launch / 'dispatch.json')
    if (request['token'] != owner['token'] or request['round'] != root.name
            or sha256_file(launch / 'request.json') != dispatch['request_sha256']
            or sha256_file(root / 'tools.zip') != request['tools_sha256']
            or sha256_file(root / 'round.json') != request['plan_sha256']
            or dispatch['job_root'] != str(job)):
        raise ValueError('The previous QA dispatch changed')
    if 'suites/startup.py' not in read_json(root / 'tools.json')['files']:
        raise ValueError(f'{host} retains {root.name}. That round predates automatic recovery. '
                         f'Use ./tools/lurker-test-suites/lurker_test.py recover --round {root.name} --host {host}.')
    script = GRANT_TOOLS + """
from lurker_lab.suites.startup import settle_job
print(json.dumps(settle_job(**request['job'])))
"""
    check = dict(job=str(job), owner=owner, request_sha256=dispatch['request_sha256'],
                 tools_sha256=request['tools_sha256'], plan_sha256=request['plan_sha256'], deadline=deadline)
    packet = dict(tools=request['tools_path'], tools_sha256=request['tools_sha256'], action='startup', job=check)
    with collection_lock(root / 'launch'):
        result = run(lock, request['python'], script, packet, timeout=7800)
        if result.get('round') != root.name or result.get('action') not in {'recover', 'released'}:
            raise ValueError('The previous job did not confirm recovery')
        if result['action'] == 'released':
            atomic_json(launch / 'recovery.json', result)
            return
    recover_host(root, site, host)


def acquire_for_test(lock, roots, plan, *, site=None):
    """On contention, try the previous QA owner's release procedure once."""
    try:
        return lock.acquire()
    except RuntimeError:
        owner = lock.inspect()
        if (not owner or plan['schema'] != 3 or owner['operation'] == plan['round']
                or not owner['operation'].startswith(('round-', 'pilot-'))
                or owner != (owner_record(lock.identity, owner['token'], owner['operation']) | {'boot': owner['boot']})):
            raise
    job = qa_directory(roots, owner['operation'])
    if site is not None:
        # Hosts from the same old round share one nonblocking collection lock.
        with _recovery_locks.setdefault(owner['operation'], Lock()):
            recover_previous(lock, owner, job, plan['deadline'], site)
    elif isinstance(lock.transport, LocalTransport):
        claim = read_json(job / 'claim.json')
        request = read_json(job / 'request.json')
        result = settle_job(job, owner, claim['request_sha256'], claim['tools_sha256'],
                            request['plan_sha256'], plan['deadline'])
        if result['action'] != 'released':
            raise ValueError('Use the coordinator to recover the previous native case')
    else:
        raise ValueError('The previous QA dispatch is unavailable')
    return lock.acquire()
