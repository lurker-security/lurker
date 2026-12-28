"""Verify and release the retained BSD grant before installation restoration."""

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
from ..openbsd.openbsd_veracrypt_recovery import close_exchange, verify_refusal_exit
from ..packages import pkg_mutation
from ..packages.retained_host import RetainedHost, run
from ..schema import digest
from ..storage.storage_recovery import open_grant, release_open_grant
from .bsd_destination_refusal import SENTINEL, bsd_destination_recipe


HOSTS = {'netbsd': ('netbsd.netbsd_storage', netbsd_mutation),
         'openbsd': ('openbsd.openbsd_storage', openbsd_mutation),
         'dragonflybsd': ('dragonfly.dragonfly_state', pkg_mutation)}


def recovery_inputs(target):
    host, bundle = target.owner['host_id'], target.bundle
    retained = set(bundle.json('host.json')['retained'])
    rows = [r for r in target.plan['plan'] if r['host'] == host and
            (r['id'] in {'B05', 'B06'} or Path(case_path(r['key'])).stem in retained)]
    if len(rows) != 3 or not {'B05', 'B06'} < {r['id'] for r in rows}:
        raise ValueError('One retained BSD case and its installation records are required.')
    row, = (r for r in rows if r['id'] not in {'B05', 'B06'})
    selected = row['id']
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
            or retained != {prefix[selected], prefix['B06'], 'package-' + transaction, 'native-process-ownership'}
            or cases['B05']['status'] != 'PASS' or cases['B06']['status'] != 'FAIL'
            or [s['id'] for s in cases['B06']['steps']] != ['all-live-resources-closed']
            or initial['exit'] != 1 or initial['output'] or initial['conflicts'] or initial.get('registrations')
            or prepared['sha256'] != artifact or prepared['transaction'] != transaction
            or installed['transaction'] != transaction or installed['action'] != 'install' or installed['exit'] != 0):
        raise ValueError('The retained BSD installation changed.')
    case = cases[selected]
    work = target.job / 'cases' / prefix[selected]
    if case['artifact_sha256'] != artifact or case['status'] != 'FAIL':
        raise ValueError('The original installed case must have failed.')
    if grant := open_grant(target, row, case, work, evidence):
        return python, transaction, artifact, work, grant['before'], grant
    if host == 'dragonflybsd' and selected == 'E11':
        from ..file_crypto.isolation_transaction import retained_preparation
        return python, transaction, artifact, work, None, retained_preparation(target, case, python, evidence)
    if host == 'dragonflybsd' and selected == 'A02':
        from ..dragonfly.dragonfly_cli_recovery import refusal_inputs
        return python, transaction, artifact, work, None, refusal_inputs(case, work, evidence)
    if host == 'openbsd' and selected == 'V02':
        from ..directories.retained_backing import backing_retry
        interpreter, resource, before = backing_retry(target, case, evidence, artifact)
        if python != interpreter:
            raise ValueError('The original OpenBSD interpreter changed.')
        return python, transaction, artifact, work, before, resource
    if host == 'openbsd' and selected in {'V01', 'V05'}:
        from ..openbsd.openbsd_veracrypt_recovery import exchange_inputs
        return python, transaction, artifact, work, *exchange_inputs(target, case, work, evidence)
    if host == 'netbsd' and selected == 'V05':
        from ..netbsd.netbsd_close_recovery import pending_close
        check = pending_close(target, case, work, evidence)
        return python, transaction, artifact, work, evidence('V05', 'storage-before'), check
    if selected != 'V07':
        raise ValueError('The retained case does not have a verified release procedure.')
    before = evidence('V07', 'before-storage')
    if host == 'openbsd' and case['key'] == bsd_destination_recipe(host, 'veracrypt')['key'] and any(
            path.endswith('-refuse-terminal.json') for path in case['evidence']):
        terminal = evidence('V07', 'refuse-terminal')
        op = work / 'refuse'
        original = evidence('V07', 'destination-before')
        args = [target.identity.sudo, '-n', '--', '/usr/local/bin/lurker', 'create', '--method', 'veracrypt',
                '--filesystem', 'ufs2', str(work / 'payload/existing-container'), '--size=512MiB']
        expected = [dict(terminal[role], kind=kind, reason='protocol', operation=str(op))
                    for role, kind in (('guardian', 'terminal-guardian'), ('process', 'process'))]
        if (case['reason'] != 'assertion' or before['valid'] is not True
                or [(s['id'], s['status']) for s in case['steps']] != [
                    ('installed-artifact-match', 'PASS'), ('native-state-readable', 'PASS'),
                    ('fixture-ready', 'PASS'), ('refuse-terminal-protocol', 'FAIL')]
                or terminal['argv'] != args or terminal['log'] != str(op / 'observed.log')
                or terminal['status'] != 'protocol-error' or terminal['protocol_error'] != 'authorization-prompt'
                or terminal['prompts'] != 0 or terminal['diagnostics'] != {'existing-destination': True}
                or terminal['exit'] is not None or terminal['retained'] is not True
                or original['sha256'] != hashlib.sha256(SENTINEL).hexdigest()
                or evidence('V07', 'retained-resources')['resources'] != expected):
            raise ValueError('The original destination refusal differs.')
        return python, transaction, artifact, work, before, dict(terminal=terminal, destination=original)
    if (case['key'] != bsd_destination_recipe(host, case['key'].split('/')[2])['key']
            or [(s['id'], s['status']) for s in case['steps']] != [
                ('installed-artifact-match', 'PASS'), ('native-state-readable', 'PASS'), ('fixture-ready', 'FAIL')]
            or any('-refuse-' in path for path in case['evidence'])
            or evidence('V07', 'destination-cleanup-error') != {'error_type': 'TypeError'}
            or evidence('V07', 'retained-resources')['resources'] != [
                dict(kind='bsd-create-destination', operation=str(work), reason='protocol')]
            or before['valid'] is not True or before != evidence('V07', 'cleanup-storage')):
        raise ValueError('The original case did not stop at the untouched V07 file.')
    return python, transaction, artifact, work, before, []


def verify_destination(work, uid, marker, original=None):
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
        if original is not None and any(original[field] != value for field, value in (
                ('device', info.st_dev), ('inode', info.st_ino), ('gid', info.st_gid),
                ('mtime_ns', info.st_mtime_ns), ('ctime_ns', info.st_ctime_ns))):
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

    if 'destination' in request:
        verify_refusal_exit(request['terminal'], request['uid'])
    if not request.get('released') and not verify_destination(request['work'], request['uid'], SENTINEL, request.get('destination')):
        raise ValueError('The destination changed.')
    archive = Path(request['archive'])
    if archive.is_symlink() or hashlib.sha256(archive.read_bytes()).hexdigest() != request['sha256']:
        raise ValueError('The original observer changed.')
    sys.path.insert(0, str(archive))
    module = importlib.import_module('lurker_lab.suites.' + request['module'])
    with tempfile.TemporaryDirectory(dir=request['work']) as root:
        return module.observe(request['sudo'], Path(root) / 'state')


def recover_bsd(root, site, host):
    with collection_lock(root / 'launch'):
        target = RetainedHost(root, site, host)
        python, transaction, artifact, work, before, resource = recovery_inputs(target)
        storage = isinstance(resource, dict) and 'grant' in resource
        check = resource if host == 'netbsd' and isinstance(resource, dict) and not storage else None
        module, mutation = HOSTS[host]
        with target.restore(transaction) as pending:
            if pending:
                if storage:
                    release_open_grant(target, resource)
                elif check is not None:
                    from ..netbsd.netbsd_close_recovery import release_closed
                    release_closed(target, python, check)
                if host == 'dragonflybsd' and isinstance(resource, dict) and resource.get('action') == 'retire-device-preparation':
                    from ..file_crypto.isolation_transaction import release_preparation
                    release_preparation(target, python, resource)
                elif host == 'dragonflybsd' and before is None:
                    from ..dragonfly.dragonfly_cli_recovery import finished_refusal
                    program = ('import json, sys\n' + inspect.getsource(finished_refusal)
                               + '\nprint(json.dumps(finished_refusal(json.load(sys.stdin))))')
                    request = dict(terminal=resource, work=str(work), uid=target.identity.uid)
                    final = run(target, python, program, request)
                    atomic_json(target.output / 'link-refusal-exit.json', final)
                else:
                    launch = load_json(regular_bytes(root, f'launch/{host}/request.json'))
                    program = '\n'.join(['import json, sys', f'SENTINEL = {SENTINEL!r}',
                                         inspect.getsource(verify_destination), inspect.getsource(verify_state),
                                         'print(json.dumps(verify_state(json.load(sys.stdin))))'])
                    request = dict(action='check-storage', work=str(work), uid=target.identity.uid, module=module,
                                   released=storage or check is not None,
                                   archive=launch['tools_path'], sha256=sha256_file(root / 'tools.zip'), sudo=target.identity.sudo)
                    def observe():
                        return run(target, launch['python'], program, request, timeout=180)

                    if host == 'openbsd' and isinstance(resource, dict) and not storage:
                        if resource.get('action') == 'resume-ufs2':
                            from ..directories.retained_backing import verify_retirement_grant
                            from ..openbsd.openbsd_plain_ffs import administrator_openbsd_plain_ffs_source
                            from ..openbsd.openbsd_preferences_observer import administrator_preferences_observer_source
                            underlay = verify_retirement_grant(target, resource)
                            sessions = dict(schema=1, action='sessions', transaction=resource['transaction'], lock=target.owner)
                            if run(target, python, administrator_preferences_observer_source(), sessions, admin=True) != dict(
                                    schema=1, sessions=[]):
                                raise ValueError('The OpenBSD CryFS session remains.')
                            proof = run(target, python, administrator_openbsd_plain_ffs_source(),
                                        resource | dict(underlay=underlay), admin=True, timeout=300)
                            if (proof['transaction'] != resource['transaction'] or proof['status'] != 'retired'
                                    or any(proof['release'][key] != 0 for key in
                                           ('kernel_vnodes', 'kernel_softraid', 'process_references'))):
                                raise ValueError('The original OpenBSD directory backing is unresolved.')
                            atomic_json(target.output / 'retired-backing.json', target.binding | proof)
                            request.update(released=True)
                        elif 'destination' in resource:
                            program = inspect.getsource(verify_refusal_exit) + '\n' + program
                            request.update(resource)
                        else:
                            request.update(released=True)
                            close_exchange(target, python, resource, observe, before)
                    if observe() != before:
                        raise ValueError('The original BSD storage inventory changed.')
                packet = dict(schema=1, transaction=transaction, lock=target.owner, action='restore')
                if host != 'dragonflybsd':
                    name = resource['row']['id'] if storage else 'V07'
                    if isinstance(resource, dict) and resource.get('action') == 'resume-ufs2':
                        name = 'V02'
                    packet['attempt'] = hashlib.sha256(f'{transaction}/{name}/restore'.encode()).hexdigest()[:32]
                proof = run(target, python, mutation.ROOT_MUTATE, packet, admin=True, timeout=600)
                if (proof['transaction'] != transaction or proof['action'] != 'restore' or proof['exit'] != 0
                        or proof['initial_restored'] is not True or host != 'dragonflybsd' and (
                            proof['attempt'] != packet['attempt'] or proof['sha256'] != artifact
                            or proof['stage'] != 'restored' or proof['candidate_processes'] != [])):
                    raise ValueError('The original BSD installation is unresolved.')
                atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=artifact))
        return target.result
