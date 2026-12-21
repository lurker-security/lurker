"""Restore an installed Linux pilot after a refused initial R06 format prompt."""

import hashlib
import inspect
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, json_bytes, load_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.packages import deb_transaction
from lurker_lab.suites.packages.retained_host import RetainedHost
from lurker_lab.suites.schema import digest
from .linux_install import native_programs
from .linux_prompt_refusal import refusal_program, refused_format
from .linux_state import mount_inventory, storage_state
from .linux_storage_fixture import administrator_storage_fixture_source, STORAGE_FIXTURE_BASE

HOSTS = {'archlinux': 'arch', 'fedora': 'rpm', 'opensuse': 'rpm', 'debian': 'deb', 'ubuntu': 'deb'}


def recovery_inputs(target):
    host = target.owner['host_id']
    rows = [r for r in target.plan['plan'] if r['host'] == host and r['id'] in ('B05', 'R06', 'B06')]
    if sorted(r['id'] for r in rows) != ['B05', 'B06', 'R06']:
        raise ValueError('One R06 case and its installation records are required.')
    bundle = target.bundle
    cases = {r['id']: bundle.json(case_path(r['key'])) for r in rows}
    prefix = {r['id']: Path(case_path(r['key'])).stem for r in rows}
    transaction = {r['id']: hashlib.sha256((target.sha + '/' + r['key']).encode()).hexdigest()[:32] for r in rows}

    def evidence(case, label):
        return bundle.json('evidence/' + prefix[case] + '-' + label + '.json')

    installed = transaction['B05']
    fixture = transaction['R06']
    job = target.job / 'cases' / prefix['R06']
    package = evidence('B05', 'package-inventory')
    prepared = evidence('B05', 'package-prepare-observation')
    observation = evidence('B05', 'package-install-observation')
    if (cases['B05']['status'] != 'PASS' or digest(cases['B05']['artifact_sha256']) != package['sha256']
            or prepared['sha256'] != package['sha256'] or prepared['initial']['package_absent'] is not True
            or prepared['transaction'] != installed or observation['transaction'] != installed
            or observation['action'] != 'install' or observation['exit'] != 0
            or cases['B06']['status'] != 'FAIL' or [s['id'] for s in cases['B06']['steps']] != ['all-live-resources-closed']
            or cases['R06']['status'] != 'FAIL' or cases['R06']['steps'][-1]['id'] != 'create-completed'
            or set(bundle.json('host.json')['retained']) != {prefix['R06'], prefix['B06'], 'package-' + installed,
                                                           'native-process-ownership'}):
        raise ValueError('The retained installation and case records differ.')
    expected = evidence('R06', 'storage-fixture-1-prepare-observation')
    claim = expected['claim']
    python = evidence('R06', 'storage-fixture-1-prepare-command')['argv'][2]
    result = evidence('R06', 'create-terminal')
    resources = evidence('R06', 'retained-resources')['resources']
    if (not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python) or claim['lock'] != target.owner
            or claim['transaction'] != fixture or claim['source'] is not None or expected['state']['status'] != 'prepared'
            or claim['image'] != f'{STORAGE_FIXTURE_BASE}/{fixture}/source/image'
            or not refused_format(result, claim['image']) or result['log'] != str(job / 'create/observed.log')
            or evidence('R06', 'desktop-storage-cleanup')['desktop_closed'] is not True
            or resources != [dict(result['guardian'], kind='terminal-guardian', reason='protocol', operation=str(job / 'create')),
                             dict(result['process'], kind='process', reason='protocol', operation=str(job / 'create')),
                             dict(kind='desktop-storage-fixture', reason='protocol', operation=str(job), transaction=fixture)]):
        raise ValueError('Only the rejected initial R06 format prompt can be recovered.')
    return python, installed, package, expected, result, evidence('R06', 'storage-before')


def run(target, python, program, request, *, admin=False, timeout=120):
    argv = [target.identity.sudo, '-n'] if admin else []
    result = target.transport.run([*argv, python, '-I', '-S', '-B', '-c', program],
                                  data=json_bytes(request), timeout=timeout, check=False)
    if result.returncode or result.stderr:
        # Only show a fixed exception class and source line. Keep native output private.
        frames = re.findall(rb'line (\d+), in ([a-zA-Z0-9_]+)', result.stderr)
        location = b' '.join(frames[-1]).decode('ascii') if frames else 'unknown'
        raise ValueError(f"Recovery stopped at {location} in {request.get('action', 'terminal')}.")
    return load_json(result.stdout)


def restore_package(target, python, installed, package):
    kind = HOSTS[target.owner['host_id']]
    request = dict(schema=1, action='restore', transaction=installed, lock=target.owner)
    if kind == 'deb':
        program = deb_transaction.ROOT_MUTATE
        request.update(files=package['files'], version=package['version'], architecture=package['native']['architecture'])
    else:
        program = native_programs(kind)[1]
        request['attempt'] = hashlib.sha256((installed + '/R06/recovery').encode()).hexdigest()[:32]
    proof = run(target, python, program, request, admin=True, timeout=1200)
    if (proof['transaction'] != installed or proof['action'] != 'restore' or proof['exit'] != 0
            or proof['initial_restored'] is not True or (kind != 'deb' and
                (proof['sha256'] != package['sha256'] or proof['stage'] != 'restored'
                 or proof['attempt'] != request['attempt'] or proof['candidate_processes'] != []))):
        raise ValueError('The original installation is unconfirmed.')


def recover_linux(root, site, host):
    with collection_lock(root / 'launch'):
        target = RetainedHost(root, site, host)
        python, installed, package, expected, result, before = recovery_inputs(target)
        claim = expected['claim']
        with target.restore(installed) as pending:
            if pending:
                def fixture(action):
                    request = dict(schema=1, lock=target.owner, transaction=claim['transaction'], action=action)
                    return run(target, python, administrator_storage_fixture_source(), request, admin=True)

                observed = fixture('inspect')
                if observed == expected:
                    sha = digest(package['files']['usr/lib/lurker/bin/lurker']['sha256'])
                    proof = run(target, python, refusal_program(), dict(result=result, claim=claim, sha256=sha))
                    if proof.get('refused') is not True or proof.get('reaped') is not True or proof['prompts'] != 0:
                        raise ValueError('The original terminal is unresolved.')
                    atomic_json(target.output / 'refusal.json', proof)
                    observed = fixture('retire')
                if (observed['claim'] != claim or observed['state'] != (expected['state'] | {'status': 'retired'})
                        or load_json((target.output / 'refusal.json').read_bytes()).get('reaped') is not True):
                    raise ValueError('The prepared storage fixture has not retired.')
                inventory = ('from pathlib import Path\nimport json\n' + inspect.getsource(mount_inventory)
                             + '\n' + inspect.getsource(storage_state) + '\nprint(json.dumps(storage_state()))\n')
                if run(target, python, inventory, dict(action='inventory')) | {'valid': True} != before:
                    raise ValueError('The storage inventory changed after the original prompt.')
                restore_package(target, python, installed, package)
                atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=package['sha256'],
                                                                     retired=claim['transaction']))
        return target.result
