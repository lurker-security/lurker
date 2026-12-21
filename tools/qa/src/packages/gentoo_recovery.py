"""Recover a verified Gentoo preparation, installation or pre-input failure."""

from dataclasses import asdict
import hashlib
from pathlib import Path
import re

from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.ssh import SSH, identify
from lurker_lab.suites.bundles import load_json, regular_bytes, verify_bundle
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.coordinator import round_host
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.linux.linux_program import BASE_SOURCE
from lurker_lab.suites.schema import digest
from .gentoo_desktop_recovery import refused_desktop, restore_desktop, restore_transaction


# No package commands or deletion. In particular, an inaccessible journal
# is not evidence that a transaction never started.
PROBE = BASE_SOURCE + """
import os, sys
owner, transaction, pid = json.load(sys.stdin)
guard_owner(owner)
if owner['host_id'] != 'gentoo' or not re.fullmatch('[a-f0-9]{32}', transaction):
    raise ValueError('wrong recovery target')
def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    raise ValueError('Gentoo preparation resources still present')
absent('/proc/' + str(pid))
absent('/var/db/lurker/lab/gentoo-transactions/' + transaction)
absent('/usr/local/share/lurker-lab/gentoo-candidates/' + transaction)
print('no-transaction')
"""


def failed_preparation(bundle, plan, plan_sha):
    row, = (row for row in plan['plan'] if row['host'] == 'gentoo' and row['id'] == 'B05')
    key = row['key']
    transaction = hashlib.sha256((plan_sha + '/' + key).encode()).hexdigest()[:32]
    prefix = Path(case_path(key)).stem
    def evidence(label):
        return bundle.json('evidence/' + prefix + '-' + label + '.json')

    retained = {'kind': 'native-package-state', 'action': 'prepare', 'transaction': transaction, 'reason': 'protocol'}
    observation = {'error': "[Errno 2] No such file or directory: '/etc/machine-id'", 'schema': 1, 'uncertain': True}
    command = evidence('package-prepare-command')
    if (evidence('retained-resources') != {'resources': [retained]}
            or evidence('package-prepare-observation') != observation
            or evidence('initial-installation') != dict(query='', query_exit=0, audit='', audit_exit=0, conflicts=[])
            or command.get('exit') != 1 or command.get('retained') is not False or command.get('status') != 'completed'):
        raise ValueError('only a completed, pre-transaction machine-ID failure can be recovered')
    expected = {'evidence/' + prefix + '-' + name + '-command.json'
                for name in ('initial-package-query', 'initial-package-audit', 'package-prepare')}
    if expected != {name for name in bundle.files if name.startswith('evidence/') and name.endswith('-command.json')}:
        raise ValueError('unexpected activity in the original Gentoo job')
    python = command['argv'][2]
    if not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python):
        raise ValueError('original Gentoo interpreter must be the versioned OS Python')
    pid = command['process']['pid']
    if type(pid) is not int or pid <= 1:
        raise ValueError('unknown preparation process')
    return prefix, transaction, pid, python


def failed_installation(bundle, plan, plan_sha):
    """Allow only a completed install with a failed Portage registration check."""
    row, = (row for row in plan['plan'] if row['host'] == 'gentoo' and row['id'] == 'B05')
    key = row['key']
    prefix = Path(case_path(key)).stem
    transaction = hashlib.sha256((plan_sha + '/' + key).encode()).hexdigest()[:32]
    case = bundle.json(case_path(key))
    artifact = digest(case['artifact_sha256'])

    def evidence(label):
        return bundle.json('evidence/' + prefix + '-' + label + '.json')

    command = evidence('package-install-command')
    python = command['argv'][2]
    prepared = evidence('package-prepare-observation')
    initial = prepared['initial']
    commands = {'evidence/' + prefix + '-' + name + '-command.json' for name in
                ('initial-package-query', 'initial-package-audit', 'package-prepare', 'package-install')}
    retained = {'kind': 'native-package-state', 'action': 'install', 'transaction': transaction, 'reason': 'protocol'}
    problem = 'Portage installed identity, ebuild or executable phase set differs from the audited recipe'
    if (case['key'] != key or case['plan_sha256'] != plan_sha or case['status'] != 'FAIL'
            or [item['id'] for item in case['steps'] if item['status'] != 'PASS'] != ['candidate-ready']
            or evidence('initial-installation') != dict(query='', query_exit=0, audit='', audit_exit=0, conflicts=[])
            or evidence('installation-mode') != dict(mode='install-supplied-package', sha256=artifact)
            or prepared['ready'] is not True or prepared['transaction'] != transaction or prepared['sha256'] != artifact
            or initial['package_absent'] is not True or initial['conflicts'] or initial['registrations']
            or not re.fullmatch(r'/usr/bin/python3\.[0-9]+', python)
            or command['argv'][:7] != ['/usr/bin/sudo', '-n', python, '-I', '-S', '-B', '-c']
            or command['status'] != 'completed' or command['exit'] != 1 or command['retained'] is not False
            or evidence('package-install-observation') != dict(schema=1, uncertain=True, error=problem)
            or evidence('retained-resources') != {'resources': [retained]}
            or bundle.json('host.json')['retained'] != [prefix, 'package-' + transaction, 'native-process-ownership']
            or commands != {name for name in bundle.files if name.startswith('evidence/') and name.endswith('-command.json')}):
        raise ValueError('Gentoo recovery requires a single failed installation observer and no other activity')
    return transaction, python, artifact


def restore_installation(transport, owner, sudo, python, transaction, artifact):
    from .gentoo_reconcile import ROOT_RECONCILE

    reconciliation = hashlib.sha256((transaction + '/B05/reconcile').encode()).hexdigest()[:32]
    request = dict(schema=1, action='reconcile-installed', transaction=transaction,
                   reconciliation=reconciliation, lock=owner)
    result = transport.run([sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_RECONCILE],
                           data=json_bytes(request), timeout=300, check=False)
    proof = load_json(result.stdout)
    if (result.returncode or result.stderr or proof.get('status') != 'PASS' or proof.get('original_action') != 'install'
            or proof['transaction'] != transaction or proof['reconciliation'] != reconciliation
            or proof['terminal_record_saved'] is not True or proof['native_command_repeated'] is not False
            or proof['original_observer_failure_preserved'] is not True):
        raise ValueError('Gentoo native installation is unresolved. ' + str(proof.get('error', '')))
    restore_transaction(transport, owner, sudo, python, transaction, artifact, 'B05')
    return proof | {'restored': True, 'sha256': artifact}


def recover_gentoo(root, site):
    with collection_lock(root / 'launch'):
        frozen = verify_archive(root)
        plan, sha = frozen['plan'], frozen['plan_sha256']
        identifier = plan['round']
        host = round_host(frozen, 'gentoo')
        raw = regular_bytes(root, 'launch/gentoo/request.json')
        request = load_json(raw)
        state = load_json(regular_bytes(root, 'launch/gentoo/state.json'))
        dispatch = load_json(regular_bytes(root, 'launch/gentoo/dispatch.json'))
        result = state['result']
        manifest = digest(result['manifest_sha256'])
        collection = load_json(regular_bytes(root, 'collection/gentoo.json'))
        if (state['status'] != 'terminal' or result['status'] != 'FAIL' or result['lock_retained'] is not True
                or request['round'] != identifier or request['plan_sha256'] != sha
                or result['round'] != identifier or result['host'] != 'gentoo'
                or hashlib.sha256(raw).hexdigest() != dispatch['request_sha256']
                or json_bytes(request['host']) != json_bytes(asdict(host))
                or collection != dict(host='gentoo', manifest_sha256=manifest, reason='ok', transfer='verified')):
            raise ValueError('original terminal Gentoo dispatch and collection required')
        bundle = verify_bundle(root / 'hosts/gentoo' / manifest, identifier, 'gentoo', sha, manifest)
        inventory = bundle.json('host.json')
        transport = SSH(site.hosts['gentoo'])
        identity = identify(transport)
        job = qa_directory(host.resolved_roots(identity.home), identifier)
        if (identity.record() != request['identity'] or inventory['boot_ids'] != [identity.boot]
                or inventory['cleanup'] != 'retained'
                or dispatch['job_root'] != state['root'] or Path(state['root']) != job):
            raise ValueError('original Gentoo identity, job or retention changed')
        workspace = artifact = None
        if any(name.endswith('-desktop-mismatch.json') for name in bundle.files):
            transaction, python, artifact, workspace = refused_desktop(bundle, plan, sha, job)
        elif any(name.endswith('-package-install-observation.json') for name in bundle.files):
            transaction, python, artifact = failed_installation(bundle, plan, sha)
        else:
            prefix, transaction, pid, python = failed_preparation(bundle, plan, sha)
            if inventory['retained'] != [prefix, 'native-process-ownership']:
                raise ValueError('additional Gentoo preparation resources remain')
        lock = HostLock(transport, identity, request['token'], identifier)
        owner = dict(schema=1, token=request['token'], operation=identifier, machine=identity.machine,
                     boot=identity.boot, uid=identity.uid, host_id='gentoo')
        output = private_directory(root / 'recovery/gentoo')
        receipt = dict(schema=1, round=identifier, host='gentoo', manifest_sha256=manifest, transaction=transaction)
        current = lock.inspect()
        if current is None:
            if load_json(regular_bytes(output, 'proof.json')) != receipt:
                raise ValueError('missing proof for an already absent lock')
        else:
            if current != owner:
                raise ValueError('machine lock belongs to another operation')
            if workspace is not None:
                proof = restore_desktop(transport, owner, identity.sudo, python, transaction, artifact, workspace)
                atomic_json(output / 'restoration.json', proof)
            elif artifact is not None:
                proof = restore_installation(transport, owner, identity.sudo, python, transaction, artifact)
                atomic_json(output / 'restoration.json', proof)
            else:
                probe = transport.run([identity.sudo, '-n', python, '-I', '-S', '-B', '-c', PROBE],
                                      data=json_bytes([owner, transaction, pid]), timeout=30)
                if probe.stderr or probe.stdout != b'no-transaction\n':
                    raise ValueError('Gentoo transaction absence could not be proven')
            atomic_json(output / 'proof.json', receipt)
            if identify(transport).record() != request['identity'] or lock.inspect() != owner:
                raise ValueError('Gentoo owner changed during recovery')
            lock.release()
            if lock.inspect() is not None:
                raise ValueError('Gentoo lock release could not be verified')
        atomic_json(output / 'released.json', receipt | {'released': True})
        return receipt | {'released': True}
