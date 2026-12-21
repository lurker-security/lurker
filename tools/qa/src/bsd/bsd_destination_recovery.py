"""Release a V07 job that stopped before the CLI received a create request."""

import hashlib
import inspect
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, sha256_file
from ..bundles import load_json, regular_bytes
from ..classification import case_path
from ..collection import collection_lock
from ..netbsd import netbsd_mutation
from ..openbsd import openbsd_mutation
from ..packages import pkg_mutation
from ..packages.retained_host import RetainedHost, run
from ..schema import digest
from .bsd_destination_refusal import SENTINEL, bsd_destination_recipe


HOSTS = {'netbsd': ('netbsd.netbsd_storage', netbsd_mutation),
         'openbsd': ('openbsd.openbsd_storage', openbsd_mutation),
         'dragonflybsd': ('dragonfly.dragonfly_state', pkg_mutation)}


def recovery_inputs(target):
    host, bundle = target.owner['host_id'], target.bundle
    retained = set(bundle.json('host.json')['retained'])
    rows = [r for r in target.plan['plan'] if r['host'] == host and
            (r['id'] in {'B05', 'B06'} or Path(case_path(r['key'])).stem in retained)]
    if sorted(r['id'] for r in rows) != ['B05', 'B06', 'V07']:
        raise ValueError('One retained BSD destination and its installation records are required.')
    cases = {r['id']: bundle.json(case_path(r['key'])) for r in rows}
    prefix = {r['id']: Path(case_path(r['key'])).stem for r in rows}

    def evidence(name, label):
        return bundle.json('evidence/' + prefix[name] + '-' + label + '.json')

    transaction = hashlib.sha256((target.sha + '/' + cases['B05']['key']).encode()).hexdigest()[:32]
    artifact = digest(cases['B05']['artifact_sha256'])
    initial = evidence('B05', 'initial-installation')
    prepared = evidence('B05', 'package-prepare-observation')
    installed = evidence('B05', 'package-install-observation')
    python = evidence('B05', 'package-prepare-command')['argv'][2]
    base = '/usr/pkg' if host == 'netbsd' else '/usr/local'
    if (not re.fullmatch(base + r'/bin/python3\.[0-9]+', python)
            or retained != {prefix['V07'], prefix['B06'], 'package-' + transaction, 'native-process-ownership'}
            or cases['B05']['status'] != 'PASS' or cases['B06']['status'] != 'FAIL'
            or [s['id'] for s in cases['B06']['steps']] != ['all-live-resources-closed']
            or initial['exit'] != 1 or initial['output'] or initial['conflicts'] or initial.get('registrations')
            or prepared['sha256'] != artifact or prepared['transaction'] != transaction
            or installed['transaction'] != transaction or installed['action'] != 'install' or installed['exit'] != 0):
        raise ValueError('The retained BSD installation changed.')
    case = cases['V07']
    work = target.job / 'cases' / prefix['V07']
    before = evidence('V07', 'before-storage')
    if (case['key'] != bsd_destination_recipe(host, case['key'].split('/')[2])['key']
            or case['artifact_sha256'] != artifact or case['status'] != 'FAIL'
            or [(s['id'], s['status']) for s in case['steps']] != [
                ('installed-artifact-match', 'PASS'), ('native-state-readable', 'PASS'), ('fixture-ready', 'FAIL')]
            or any('-refuse-' in path for path in case['evidence'])
            or evidence('V07', 'destination-cleanup-error') != {'error_type': 'TypeError'}
            or evidence('V07', 'retained-resources')['resources'] != [
                dict(kind='bsd-create-destination', operation=str(work), reason='protocol')]
            or before['valid'] is not True or before != evidence('V07', 'cleanup-storage')):
        raise ValueError('The original case did not stop at the untouched V07 file.')
    return python, transaction, artifact, work, before


def verify_destination(work, uid, marker):
    """Keep the original marker. Check its private parent, bytes and lease."""
    import fcntl
    import os
    from pathlib import Path

    payload = Path(work) / 'payload'
    if not 0 < os.getuid() == os.geteuid() == uid or payload.resolve(strict=True) != payload:
        return False
    parent = payload.lstat()
    if parent.st_mode != 0o40700 or parent.st_uid != uid or os.listdir(payload) != ['existing-container']:
        return False
    path = payload / 'existing-container'
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_size != len(marker)
                or info.st_uid != uid or info.st_gid not in {os.getgid(), parent.st_gid}):
            return False
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return os.read(fd, len(marker) + 1) == marker and os.path.samestat(info, path.lstat())
    finally:
        os.close(fd)


def verify_state(request):
    import hashlib
    import importlib
    from pathlib import Path
    import sys
    import tempfile

    if not verify_destination(request['work'], request['uid'], SENTINEL):
        raise ValueError('The destination changed.')
    archive = Path(request['archive'])
    if archive.is_symlink() or hashlib.sha256(archive.read_bytes()).hexdigest() != request['sha256']:
        raise ValueError('The original observer changed.')
    sys.path.insert(0, str(archive))
    module = importlib.import_module('lurker_lab.suites.' + request['module'])
    with tempfile.TemporaryDirectory(dir=request['work']) as root:
        return module.observe(request['sudo'], Path(root) / 'state')


def recover_destination(root, site, host):
    with collection_lock(root / 'launch'):
        target = RetainedHost(root, site, host)
        python, transaction, artifact, work, before = recovery_inputs(target)
        module, mutation = HOSTS[host]
        with target.restore(transaction) as pending:
            if pending:
                launch = load_json(regular_bytes(root, f'launch/{host}/request.json'))
                program = '\n'.join(['import json, sys', f'SENTINEL = {SENTINEL!r}',
                                     inspect.getsource(verify_destination), inspect.getsource(verify_state),
                                     'print(json.dumps(verify_state(json.load(sys.stdin))))'])
                request = dict(action='check-destination', work=str(work), uid=target.identity.uid, module=module,
                               archive=launch['tools_path'], sha256=sha256_file(root / 'tools.zip'), sudo=target.identity.sudo)
                if run(target, launch['python'], program, request, timeout=180) != before:
                    raise ValueError('The original BSD storage inventory changed.')
                packet = dict(schema=1, transaction=transaction, lock=target.owner, action='restore')
                if host != 'dragonflybsd':
                    packet['attempt'] = hashlib.sha256((transaction + '/V07/restore').encode()).hexdigest()[:32]
                proof = run(target, python, mutation.ROOT_MUTATE, packet, admin=True, timeout=600)
                if (proof['transaction'] != transaction or proof['action'] != 'restore' or proof['exit'] != 0
                        or proof['initial_restored'] is not True or host != 'dragonflybsd' and (
                            proof['attempt'] != packet['attempt'] or proof['sha256'] != artifact
                            or proof['stage'] != 'restored' or proof['candidate_processes'] != [])):
                    raise ValueError('The original BSD installation is unresolved.')
                atomic_json(target.output / 'restoration.json', dict(restored=True, marker_preserved=True, sha256=artifact))
        return target.result
