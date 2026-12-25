"""Restore a Linux storage pilot after a refused format prompt or verified fixture retirement."""

import hashlib
import inspect
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, load_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.interfaces.helper_create_facts import failed_create_source
from lurker_lab.suites.packages import deb_transaction
from lurker_lab.suites.packages.retained_host import RetainedHost, run
from lurker_lab.suites.schema import digest
from .linux_install import native_programs
from .linux_prompt_refusal import refusal_program, refused_format, refused_login_create
from .linux_state import _unattached_loop, activated_binfmt, mount_inventory, storage_restored, storage_state
from .linux_storage_fixture import administrator_storage_fixture_source, STORAGE_FIXTURE_BASE

HOSTS = {'archlinux': 'arch', 'fedora': 'rpm', 'opensuse': 'rpm', 'debian': 'deb', 'ubuntu': 'deb'}


def backing_inputs(owner, case, evidence):
    """Admit only a failed V02 path check before any directory action."""
    host = owner['host_id']
    transaction = hashlib.sha256((owner['token'] + case['key']).encode()).hexdigest()[:32]
    refused = dict(schema=1, status='refused', problem='The OpenZFS pool has a different vdev path')
    resource = dict(kind=host + '-preferences-backing', transaction=transaction, reason='protocol')
    command = evidence('V02', 'preferences-prepare-backing-command')
    python = command['argv'][3]
    before = evidence('V02', 'preferences-storage-before')
    if (case['key'] != f'{host}/V02/cryfs/zfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
            or not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python) or before.get('valid') is not True
            or command['status'] != 'completed' or command['exit'] != 1
            or [(s['id'], s['status']) for s in case['steps']] != [
                ('installed-artifact-match', 'PASS'), ('native-openzfs-tools-ready', 'PASS'),
                ('pinned-inputs-match', 'PASS'), ('native-inventory-readable', 'PASS'), ('plain-zfs-backing', 'FAIL')]
            or evidence('V02', 'preferences-prepare-backing-observation') != refused
            or evidence('V02', 'preferences-retire-backing-observation') != refused
            or evidence('V02', 'retained-resources')['resources'] != [resource]):
        raise ValueError('The retained OpenZFS backing differs from the failed path check.')
    return python, dict(schema=1, action='retire', lock=owner, transaction=transaction), before


def retired_vault(case, job, prepared, evidence, before):
    """Match a finished vault that failed only the native inventory comparison."""
    code = case['key'].split('/')[1]
    claim = prepared['claim']
    cleanup = evidence(code, 'storage-cleanup')
    closed = evidence(code, 'storage-fixture-9-verify-closed-observation')
    retired = evidence(code, 'storage-fixture-10-retire-observation')
    state = retired['state']
    release = state['release']
    after = evidence(code, 'storage-after')
    resource = dict(kind='installed-storage-fixture', reason='protocol', operation=str(job), transaction=claim['transaction'])
    if (case['cleanup'] != 'retained' or case['steps'][-1]['id'] != 'native-inventory-restored'
            or any(step['status'] != 'PASS' for step in case['steps'][:-1])
            or evidence(code, 'retained-resources')['resources'] != [resource]
            or cleanup['transaction'] != claim['transaction'] or cleanup['retired'] is not True
            or cleanup['inventory_restored'] is not False or cleanup['close_attempted'] is not False
            or closed['claim'] != retired['claim'] or retired['claim']['source'] is None
            or retired['claim'] != claim | {field: retired['claim'][field] for field in ('source', 'profile')}
            or closed['state']['status'] != 'closed' or state['next_phase'] != 3 or state['current_chain'] is not None
            or state != closed['state'] | dict(status='retired', release=release)
            or release['kernel_loops'] != 0 or release['process_references'] != 0
            or before == after or before['devices'] != after['devices'] or not storage_restored(before, after)):
        raise ValueError('The recorded vault release or native inventory is unresolved')
    return retired


def recovery_inputs(target):
    host = target.owner['host_id']
    bundle = target.bundle
    retained = bundle.json('host.json')['retained']
    rows = [r for r in target.plan['plan'] if r['host'] == host and (r['id'] in {'B05', 'B06'}
            or (r['id'] in {'L02', 'R02', 'R06', 'S04', 'S06', 'V02'}
                or r['key'] == f'{host}/S03/luks/btrfs/container/file/mixed/cli/passphrase/aes/default'
                or r['key'] in {f'{host}/L03/luks/btrfs/inner/file/mixed/cli/{method}/aes/default'
                                for method in ('keyfile', 'passphrase')}
                or r['id'] == 'V01' and '/mixed/cli/' in r['key'])
            and Path(case_path(r['key'])).stem in retained)]
    ids = sorted(r['id'] for r in rows)
    if len(ids) != 3 or ids[:2] != ['B05', 'B06']:
        raise ValueError('One retained storage case and its installation records are required.')
    selected = ids[-1]
    cases = {r['id']: bundle.json(case_path(r['key'])) for r in rows}
    prefix = {r['id']: Path(case_path(r['key'])).stem for r in rows}
    transaction = {r['id']: hashlib.sha256((target.sha + '/' + r['key']).encode()).hexdigest()[:32] for r in rows}

    def evidence(case, label):
        return bundle.json('evidence/' + prefix[case] + '-' + label + '.json')

    installed = transaction['B05']
    fixture = transaction[selected]
    job = target.job / 'cases' / prefix[selected]
    package = evidence('B05', 'package-inventory')
    prepared = evidence('B05', 'package-prepare-observation')
    observation = evidence('B05', 'package-install-observation')
    if (cases['B05']['status'] != 'PASS' or digest(cases['B05']['artifact_sha256']) != package['sha256']
            or prepared['sha256'] != package['sha256'] or prepared['initial']['package_absent'] is not True
            or prepared['transaction'] != installed or observation['transaction'] != installed
            or observation['action'] != 'install' or observation['exit'] != 0
            or cases['B06']['status'] != 'FAIL' or [s['id'] for s in cases['B06']['steps']] != ['all-live-resources-closed']
            or cases[selected]['status'] != 'FAIL' or cases[selected]['steps'][-1]['status'] != 'FAIL'
            or set(retained) != {prefix[selected], prefix['B06'], 'package-' + installed,
                                                           'native-process-ownership'}):
        raise ValueError('The retained installation and case records differ.')
    if selected == 'R02':
        from .linux_cryfs_recovery import mount_inputs
        python, request, before = mount_inputs(target.owner, cases[selected], job, evidence, package,
                                               mount_home=target.identity.home if target.test_in_home else None)
        return python, installed, package, None, request, before
    if selected == 'V02':
        python, request, before = backing_inputs(target.owner, cases[selected], evidence)
        return python, installed, package, None, request, before
    if selected == 'L02':
        from .linux_cross_mode_recovery import cross_mode_inputs
        python, request = cross_mode_inputs(target, cases[selected], job, evidence, package)
        return python, installed, package, None, request, None
    expected = evidence(selected, 'storage-fixture-1-prepare-observation')
    claim = expected['claim']
    python = evidence(selected, 'storage-fixture-1-prepare-command')['argv'][2]
    resources = evidence(selected, 'retained-resources')['resources']
    if (not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python) or claim['lock'] != target.owner
            or claim['transaction'] != fixture or claim['source'] is not None or expected['state']['status'] != 'prepared'
            or claim['image'] != f'{STORAGE_FIXTURE_BASE}/{fixture}/source/image'
            or (selected in {'S06', 'R06'} and evidence(selected, 'desktop-storage-cleanup')['desktop_closed'] is not True)):
        raise ValueError('The retained host does not match its storage fixture.')
    before = evidence(selected, 'storage-before')
    step = cases[selected]['steps'][-1]['id']
    reopen = (selected == 'V01' and step in {'open-append-completed', 'open-verify-completed'}
              and evidence(selected, step.removesuffix('-completed') + '-terminal')['protocol_error']
              == 'storage-prompt-proof-unavailable')
    if reopen or (selected in {'S03', 'V01'} and step == 'native-inventory-restored'):
        grant, = target.grants
        if (grant['key'] != cases[selected]['key'] or target.recipes[grant['recipe_sha256']]['operation'] != 'cli-storage'
                or before['valid'] is not True or evidence('B06', 'package-probe-observation')['candidate_processes']):
            raise ValueError('The original installed vault grant changed')
        if reopen:
            from .linux_open_refusal import reopen_inputs
            previous, request = reopen_inputs(cases[selected], evidence, expected, job)
            return python, installed, package, previous, request, before
        retired = retired_vault(cases[selected], job, expected, evidence, before)
        return python, installed, package, retired, None, before
    if selected == 'V01' and step == 'open-verify-completed':
        from .linux_lease_recovery import late_exit
        previous, request = late_exit(cases[selected], evidence, expected, job, package)
        return python, installed, package, previous, request, before
    if selected == 'L03' and step == 'open-write-completed':
        from .linux_open_refusal import open_inputs
        bound, request = open_inputs(cases[selected], evidence, expected, job, package)
        return python, installed, package, bound, request, before
    if selected == 'S04':
        helper = evidence(selected, 'create-private-json')
        source = failed_create_source(helper)
        if (not source or step != 'create-response-ok'
                or helper['log'] != str(job / 'create/observed.log')
                or resources != [dict(kind='installed-storage-fixture', reason='protocol', operation=str(job),
                                      transaction=fixture)]):
            raise ValueError('The original helper and its file are unresolved.')
        return python, installed, package, expected, {'failed_source': source}, before
    if selected == 'S06':
        desktop = evidence(selected, 'desktop-input')
        if (step != 'create-input-completed' or desktop['status'] != 'failed'
                or desktop['reason'] != 'desktop-storage-transition-timeout'
                or desktop['retained'] or desktop['cleanup'] != 'clean'
                or desktop['observations']['desktop_exit'] != 0 or not desktop['observations']['normal_close_sent']
                or resources != [dict(kind='desktop-storage-fixture', reason='protocol', operation=str(job),
                                      transaction=fixture)]):
            raise ValueError('The original desktop and its processes are unresolved.')
        return python, installed, package, expected, 'preserve-stage', before
    result = evidence(selected, 'create-terminal')
    if result['log'] != str(job / 'create/observed.log'):
        raise ValueError('The original terminal directory changed.')
    if selected == 'S03':
        from .linux_lease_recovery import stopped_create
        grant, = target.grants
        if (grant['key'] != cases[selected]['key'] or step != 'create-completed' or before['valid'] is not True
                or expected['state']['current_chain'] is not None or expected['state']['next_phase'] != 0
                or evidence(selected, 'storage-cleanup')['close_attempted'] is not False
                or evidence('B06', 'package-probe-observation')['candidate_processes']):
            raise ValueError('The original CLI create is unresolved')
        return python, installed, package, expected, {'stopped': stopped_create(result, claim, resources, job)}, before
    if selected == 'L03':
        from .linux_force_recovery import replacement_source
        if (step != 'force-closed-atomic-publication' or any(s['status'] != 'PASS' for s in cases[selected]['steps'][:-1])
                or resources != [dict(kind='installed-storage-fixture', reason='protocol', operation=str(job), transaction=fixture)]
                or evidence(selected, 'keyfile-private-cleanup') != {'clean': False}
                or before != evidence(selected, 'force-closed-before') or before != evidence(selected, 'force-closed-after')):
            raise ValueError('The failed publication records differ.')
        source = replacement_source(claim, job, result, evidence(selected, 'force-closed-terminal'),
                                    evidence(selected, 'force-closed-publication'))
        return python, installed, package, expected, {'replacement': source, 'job': str(job)}, before
    if selected == 'R06' and step == 'native-inventory-restored':
        retired = evidence('R06', 'storage-fixture-12-retire-observation')
        if (resources != [dict(kind='desktop-storage-fixture', reason='protocol', operation=str(job), transaction=fixture)]
                or not evidence('R06', 'desktop-storage-cleanup')['retired']
                or any(s['status'] != 'PASS' for s in cases['R06']['steps'][:-1])
                or retired['claim']['lock'] != target.owner or retired['claim']['transaction'] != fixture
                or retired['claim']['image'] != claim['image'] or retired['state']['status'] != 'retired'
                or retired['state']['next_phase'] != 3 or retired['state']['current_chain'] is not None):
            raise ValueError('The original R06 fixture is unresolved.')
        return python, installed, package, retired, None, before
    login = selected == 'V01'
    if login and (claim['luks_format'] != 'tcrypt' or claim['filesystem'] != {'type': 'ext4'}):
        raise ValueError('The original VeraCrypt filesystem changed.')
    refused = refused_login_create if login else refused_format
    kind = 'installed-storage-fixture' if login else 'desktop-storage-fixture'
    if (step != 'create-completed' or not refused(result, claim['image'])
            or resources != [dict(result['guardian'], kind='terminal-guardian', reason='protocol', operation=str(job / 'create')),
                             dict(result['process'], kind='process', reason='protocol', operation=str(job / 'create')),
                             dict(kind=kind, reason='protocol', operation=str(job), transaction=fixture)]):
        raise ValueError('The original create prompt is unresolved.')
    return python, installed, package, expected, result, before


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


def inventory_program():
    return ("import json, re, sys\nfrom pathlib import Path\n"
            + "\n".join(inspect.getsource(f) for f in (mount_inventory, storage_state, _unattached_loop,
                                                      activated_binfmt, storage_restored))
            + "\nprint(json.dumps(storage_restored(json.load(sys.stdin)['before'], storage_state() | {'valid':True})))\n")


def recover_linux(root, site, host):
    with collection_lock(root / 'launch'):
        target = RetainedHost(root, site, host, allow_failed_install=HOSTS[host] == 'rpm')
        if target.failed_install:
            from .linux_audit_recovery import release_audit
            if not release_audit(target):
                raise ValueError('The incomplete RPM job is not a retained initial audit.')
            return target.result
        python, installed, package, expected, result, before = recovery_inputs(target)
        if expected is None and result['action'] == 'retire':
            from .linux_plain_btrfs import administrator_plain_btrfs_source
            with target.restore(installed) as pending:
                if pending:
                    backing = result.pop('backing', None)
                    close = result.pop('close', None)
                    source = administrator_plain_btrfs_source('btrfs' if close else 'zfs')
                    if close:
                        from ..directories.session_program import session_program
                        from .linux_cryfs_recovery import close_folder
                        path = target.output / 'cryfs-close.json'
                        if not path.exists():
                            if run(target, python, source, result | dict(action='observe'), admin=True) != backing:
                                raise ValueError('The original Btrfs backing changed.')
                            closed = run(target, python, session_program(close_folder), close, timeout=300)
                            if closed != dict(closed=True, source=close['source']):
                                raise ValueError('The original Linux folder is unresolved.')
                            atomic_json(path, target.binding | closed)
                        if load_json(path.read_bytes()) != target.binding | dict(closed=True, source=close['source']):
                            raise ValueError('The original CryFS close record changed.')
                    proof = run(target, python, source, result, admin=True)
                    if (proof['transaction'] != result['transaction'] or proof['status'] != 'retired'
                            or proof['release']['kernel_loops'] != 0 or proof['release']['process_references'] != 0
                            or run(target, python, inventory_program(), dict(action='inventory', before=before)) is not True):
                        raise ValueError('The original Linux directory backing is unresolved.')
                    atomic_json(target.output / 'retired-backing.json', target.binding | proof)
                    restore_package(target, python, installed, package)
                    atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=package['sha256']))
            return target.result
        if expected is None:
            from .linux_cross_mode_recovery import recovery_program
            with target.restore(installed) as pending:
                if pending:
                    proof_path = target.output / 'closed-login.json'
                    if not proof_path.exists():
                        proof = run(target, python, recovery_program(), result, timeout=300)
                        if proof['clean'] is not True:
                            raise ValueError('The original cross-mode files are unresolved.')
                        atomic_json(proof_path, target.binding | proof)
                    proof = load_json(proof_path.read_bytes())
                    if (proof | target.binding) != proof or proof['clean'] is not True:
                        raise ValueError('The login mount release record changed.')
                    restore_package(target, python, installed, package)
                    atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=package['sha256']))
            return target.result
        claim = expected['claim']
        from .linux_lease_recovery import confirm_terminal_exit
        confirmation = None
        if isinstance(result, dict) and 'stopped' in result:
            confirmation = confirm_terminal_exit, result['stopped']
        if isinstance(result, dict) and 'helper_start' in result:
            confirmation = confirm_terminal_exit, dict(result=result['open_refusal'], owner=claim['lock'],
                                                       loop=result['loop'], source=claim['source'])
        with target.restore(installed, confirmation=confirmation) as pending:
            if pending:
                def fixture(action, **extra):
                    request = dict(schema=1, lock=target.owner, transaction=claim['transaction'], action=action, **extra)
                    options = dict(luks_format=claim.get('luks_format', 'luks2'))
                    if 'filesystem' in claim:
                        request['filesystem'] = claim['filesystem']
                        kind = claim['filesystem']['type']
                        options['allow_ufs'] = kind in {'ufs1', 'ufs2'}
                        if not options['allow_ufs'] or options['luks_format'] == 'tcrypt':
                            options['native_filesystem'] = kind
                    return run(target, python, administrator_storage_fixture_source(**options), request, admin=True)

                observed = fixture('inspect')
                helper_failure = isinstance(result, dict) and set(result) == {'failed_source'}
                if isinstance(result, dict) and 'stopped' in result:
                    if observed == expected:
                        if run(target, python, inventory_program(), dict(action='inventory', before=before)) is not True:
                            raise ValueError('The original inventory differs before retirement.')
                        observed = fixture('retire')
                    if observed['claim'] != claim or observed['state'] != expected['state'] | {'status': 'retired'}:
                        raise ValueError('The original empty fixture did not retire')
                elif isinstance(result, dict) and 'late_exit' in result:
                    from .linux_lease_recovery import release_late_exit
                    release_late_exit(target, python, result, fixture, expected, observed)
                elif isinstance(result, dict) and 'open_refusal' in result:
                    from .linux_open_refusal import release_open
                    release_open(target, python, result, fixture, expected, observed)
                elif isinstance(result, dict) and set(result) == {'replacement', 'job'}:
                    from .linux_force_recovery import keyfile_cleanup_program, retire_replacement
                    if run(target, python, inventory_program(), dict(action='inventory', before=before)) is not True:
                        raise ValueError('The original inventory differs before retirement.')
                    observed = retire_replacement(fixture, expected, observed, result['replacement'])
                    atomic_json(target.output / 'replacement.json', observed)
                    clean = run(target, python, keyfile_cleanup_program(), dict(action='keyfiles', job=result['job']))
                    if clean is not True:
                        raise ValueError('The two private key files are unresolved.')
                elif result == 'preserve-stage' or helper_failure:
                    if observed == expected:
                        observed = fixture('preserve-stage', **(result if helper_failure else {}))
                    if (observed['claim'] != claim or observed['state']['status'] != 'retired'
                            or (helper_failure and observed['state']['preserved']['source'] != result['failed_source'])
                            or observed['state']['preserved']['release']['kernel_loops'] != 0
                            or observed['state']['preserved']['release']['process_references'] != 0):
                        raise ValueError('The failed helper stage is unresolved.')
                    atomic_json(target.output / 'preserved.json', observed['state']['preserved'])
                elif result is None:
                    if observed != expected:
                        raise ValueError('The original retirement record changed.')
                else:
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
                request = dict(action='inventory', before=before)
                if run(target, python, inventory_program(), request) is not True:
                    raise ValueError('The original storage inventory has not been restored.')
                restore_package(target, python, installed, package)
                atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=package['sha256'],
                                                                     retired=claim['transaction']))
        return target.result
