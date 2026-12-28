"""Recover a verified Gentoo preparation or installation failure."""

import hashlib
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.linux.linux_program import BASE_SOURCE
from lurker_lab.suites.schema import digest
from .retained_host import RetainedHost
from .gentoo_mutation import ROOT_MUTATE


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
absent('/srv/build/lurker/protected/lab/gentoo-transactions/' + transaction)
absent('/srv/build/lurker/protected/gentoo-candidates/' + transaction)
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
    attempt = hashlib.sha256((transaction + '/B05/recovery').encode()).hexdigest()[:32]
    command = dict(schema=1, lock=owner, transaction=transaction, action='restore', attempt=attempt)
    result = transport.run([sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_MUTATE],
                           data=json_bytes(command), timeout=3900)
    restored = load_json(result.stdout)
    if (result.stderr or restored['transaction'] != transaction or restored['sha256'] != artifact
            or restored['action'] != 'restore' or restored['attempt'] != attempt or restored['stage'] != 'restored'
            or restored['candidate_processes'] != [] or restored['exit'] != 0 or restored['initial_restored'] is not True):
        raise ValueError('Gentoo initial package state could not be verified')
    return proof | {'restored': True, 'sha256': artifact}


def recover_gentoo(root, site):
    with collection_lock(root / 'launch'):
        target = RetainedHost(root, site, 'gentoo')
        plan, sha, bundle = target.plan, target.sha, target.bundle
        inventory = bundle.json('host.json')
        transport, identity, owner = target.transport, target.identity, target.owner
        artifact = None
        if any(name.endswith('-package-install-observation.json') for name in bundle.files):
            transaction, python, artifact = failed_installation(bundle, plan, sha)
        else:
            prefix, transaction, pid, python = failed_preparation(bundle, plan, sha)
            if inventory['retained'] != [prefix, 'native-process-ownership']:
                raise ValueError('additional Gentoo preparation resources remain')
        with target.restore(transaction) as pending:
            if pending and artifact is not None:
                proof = restore_installation(transport, owner, identity.sudo, python, transaction, artifact)
                atomic_json(target.output / 'restoration.json', proof)
            elif pending:
                probe = transport.run([identity.sudo, '-n', python, '-I', '-S', '-B', '-c', PROBE],
                                      data=json_bytes([owner, transaction, pid]), timeout=30)
                if probe.stderr or probe.stdout != b'no-transaction\n':
                    raise ValueError('Gentoo transaction absence could not be proven')
        return target.result
