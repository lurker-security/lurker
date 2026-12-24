"""Restore a retained installation after the second V10 checkpoint lost case order."""

from dataclasses import asdict
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat

from .fuse_mounts import assigned_parent, home_parent, parent_identity, release_parent
from lurker_lab.common.build_temporary import retire_temporary, temporary_parent
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.guest_reboot import owner_record, same_machine
from lurker_lab.common.transport.ssh import Identity, SSH, identify
from lurker_lab.suites.bundles import load_json, regular_bytes
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.coordinator import round_host
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.packages.gentoo_desktop_recovery import restore_transaction
from lurker_lab.suites.packages.retained_host import RetainedHost, run
from lurker_lab.suites.planning.execution_order import execution_order
from lurker_lab.suites.round_reboot import reboot_stage_name
from lurker_lab.suites.schema import digest
from .linux_directory_reboot import linux_directory_reboot_recipe
from .linux_guard import administrator_python, root_path
from .linux_plain_btrfs import administrator_plain_btrfs_source
from .linux_prompt_recovery import restore_package


STOP = dict(schema=1, status='failed', lock_retained=True,
            reason='the native reboot checkpoint skipped or reordered cases')


def interrupted_reboot(root, host):
    if host not in {'archlinux', 'debian', 'gentoo'}:
        return False
    try:
        state = load_json(regular_bytes(root, f'launch/{host}/state.json'))
    except FileNotFoundError:
        return False
    return state['status'] == 'terminal' and state['result'] == STOP


def resume_record(launch, request, key):
    stage = reboot_stage_name(key)
    raw = regular_bytes(launch, stage + '/resume.json')
    original = load_json(raw)
    resume = original.pop('resume')
    result = resume['result']
    if (original != request or resume['case_key'] != key
            or load_json(regular_bytes(launch, stage + '/resume.launch.json')) != {
                'request_sha256': hashlib.sha256(raw).hexdigest()}
            or result != load_json(regular_bytes(launch, stage + '/result.json'))
            or result['boot'] != load_json(regular_bytes(launch, stage + '/boot.json'))
            or result['status'] != 'PASS' or result['boot']['status'] != 'verified'):
        raise ValueError('The reboot dispatch or its result changed.')
    return Identity(**result['boot']['after']), digest(resume['checkpoint_sha256'])


def checkpoint_inputs(record, keys, original, previous, owner, plan_sha, package, python):
    """Match the exact old order error. No other interrupted run is eligible."""
    first, second = keys[-2:]
    state, case = record['state'], record['case']
    before = record['outcomes']
    if (record['schema'] != 1 or record['token'] != owner['token'] or record['plan_sha256'] != plan_sha
            or record['case_key'] != second or record['before'] != previous.record()
            or record['boot_ids'] != [original.boot, previous.boot] or record['restoration'] is not None
            or record['completed_keys'] != sorted(keys[:-2]) + [first] or set(before) != set(keys[:-1])
            or before[keys[0]]['status'] != 'PASS' or before[first]['status'] != 'PASS'
            or before[first]['cleanup'] != 'clean' or case['cleanup'] != 'unknown'
            or case['steps'][-1]['id'] != 'open-fixture-ready-for-reboot'
            or any(step['status'] != 'PASS' for step in case['steps'])
            or any(state[key] != [] for key in ('resources', 'retained', 'pending_cleanup'))):
        raise ValueError('The saved reboot or case history differs.')
    transaction = hashlib.sha256((plan_sha + '/' + keys[0]).encode()).hexdigest()[:32]
    candidate = state['candidate']
    install = dict(id=transaction, lock=owner, restored=False)
    if original.host_id != 'debian':
        install.update(kind={'archlinux': 'arch', 'gentoo': 'gentoo'}[original.host_id], python=python)
    if (state['package_transaction'] != install
            or state['product_commit'] != package['product_commit']
            or any(package[k] != candidate[k] for k in ('sha256', 'bytes', 'version'))
            or state['installed']['files'] != candidate['files'] or state['installed']['sha256'] != package['sha256']
            or any(row['artifact_sha256'] != package['sha256'] for row in (before[keys[0]], before[first], case))):
        raise ValueError('The original package transaction differs.')
    fixture = hashlib.sha256((owner['token'] + second).encode()).hexdigest()[:32]
    backing = record['request']['backing']
    if backing['transaction'] != fixture or backing['status'] != 'ready' or backing['boot'] != previous.boot:
        raise ValueError('The original Btrfs backing differs.')
    return transaction, fixture, candidate


def private_bytes(path, limit):
    if path.resolve(strict=True) != path:
        raise ValueError('A private run path changed.')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > limit):
            raise ValueError('The private run file changed.')
        return stream.read(limit + 1)


def login_check(request):
    job = Path(request['job'])
    raw = private_bytes(job / (request['stage'] + '.json'), 32 << 20)
    if hashlib.sha256(raw).hexdigest() != request['sha256']:
        raise ValueError('The saved checkpoint changed.')
    record = json.loads(raw)
    saved = record['request']
    case = job / 'cases' / hashlib.sha256(request['key'].encode()).hexdigest()
    grant = json.loads(private_bytes(case / 'resources.json', 65536)) if request.get('test_in_home') else {}
    if request.get('test_in_home') and 'home_mount' not in grant:
        raise ValueError('The original FUSE mount grant is missing.')
    point = assigned_parent(case, grant) / 'mount'
    current = mount_root_metadata(point.lstat())
    if (point.resolve(strict=True) != point or point.is_mount() or any(point.iterdir())
            or os.statvfs(point).f_fsid != saved['underlay_fsid']
            or current != saved['underlay'] | {'device': current['device']}):
        raise ValueError('The original cleartext mount directory differs.')
    secret = case / 'reboot-credential'
    remove = request['action'] == 'cleanup'
    if remove and not request['retired']:
        raise ValueError('The backing release is unconfirmed.')
    if not request['retired'] or os.path.lexists(secret):
        if hashlib.sha256(private_bytes(secret, 128)).hexdigest() != saved['credential_sha256']:
            raise ValueError('The disposable credential differs.')

    temp = json.loads(private_bytes(job / 'temporary.json', 4096))
    original = json.loads(private_bytes(Path(request['facts']) / 'evidence/build-temporary.json', 4096))
    if original != dict(schema=1, temporary=temp):
        raise ValueError('The private temporary directory record differs.')
    if remove:
        release_parent(case, grant)
        secret.unlink(missing_ok=True)
        return retire_temporary(temp, eligible=True, confirmed_reboot=True, temp_root=request['temp_root'])
    return dict(python=administrator_python(), checkpoint=record)


def login_program():
    return ('import hashlib, json, os, pwd, re, shutil, stat, sys\nfrom pathlib import Path\n'
            + '\n'.join(inspect.getsource(f) for f in (root_path, administrator_python, temporary_parent,
                         retire_temporary, mount_root_metadata, private_bytes, home_parent,
                         parent_identity, assigned_parent, release_parent, login_check))
            + '\nprint(json.dumps(login_check(json.load(sys.stdin))))\n')


class RebootHost(RetainedHost):
    """Use two verified reboot dispatches in place of a missing final host bundle."""

    def __init__(self, root, site, host_id):
        frozen = verify_archive(root)
        plan, sha = frozen['plan'], frozen['plan_sha256']
        host = round_host(frozen, host_id)
        launch = root / 'launch' / host_id
        raw = regular_bytes(launch, 'request.json')
        request = load_json(raw)
        dispatch = load_json(regular_bytes(launch, 'dispatch.json'))
        state = load_json(regular_bytes(launch, 'state.json'))
        first, second = (linux_directory_reboot_recipe(host_id, name)['key'] for name in ('cryfs', 'cryptomator'))
        original = Identity(**request['identity'])
        roots = host.resolved_roots(original.home)
        job = qa_directory(roots, root.name)
        stage = reboot_stage_name(second)
        if (not interrupted_reboot(root, host_id) or host.allow_reboot is not True or original.host_id != host_id
                or plan['round'] != root.name or request['round'] != root.name or request['plan_sha256'] != sha
                or json_bytes(request['host']) != json_bytes(asdict(host))
                or dispatch['request_sha256'] != hashlib.sha256(raw).hexdigest()
                or dispatch['job_root'] != str(job) or state['root'] != str(job / stage)):
            raise ValueError('The original reboot dispatch differs.')
        previous, _ = resume_record(launch, request, first)
        latest, checksum = resume_record(launch, request, second)
        self.transport = SSH(site.hosts[host_id])
        self.identity = identify(self.transport)
        if (self.identity != latest or len({original.boot, previous.boot, latest.boot}) != 3
                or any(not same_machine(original, i) or i.release != original.release for i in (previous, latest))):
            raise ValueError('The original machine or boot history differs.')
        self.expected = latest.record()
        self.owner = owner_record(original, request['token'], root.name)
        self.lock = HostLock(self.transport, original, request['token'], root.name)
        self.output = private_directory(root / 'recovery' / host_id)
        self.binding = dict(schema=1, round=root.name, host=host_id, checkpoint_sha256=checksum)
        keys = [row['key'] for row in execution_order([r for r in plan['plan'] if r['host'] == host_id],
                                                       frozen['catalog']['recipes'])]
        keys = keys[:keys.index(second) + 1]
        if not keys[0].startswith(host_id + '/B05/') or keys[-2] != first:
            raise ValueError('The original execution order differs.')
        retired = (self.output / 'retired-backing.json').exists()
        if retired:
            proof = load_json(regular_bytes(self.output, 'retired-backing.json'))
            if proof != proof | self.binding or proof['status'] != 'retired':
                raise ValueError('The saved backing release differs.')
        self.login = request['python']
        self.check = dict(action='checkpoint', stage=stage, job=str(job), key=second, sha256=checksum,
                          facts=str(Path(roots['result_root']) / root.name / host_id / 'facts'),
                          temp_root=roots.get('temp_root'), retired=retired, test_in_home=host.test_in_home)
        result = run(self, self.login, login_program(), self.check)
        self.python = result['python']
        if not re.fullmatch(r'/usr/bin/python3\.[0-9]+', self.python):
            raise ValueError('The native Python path differs.')
        package = load_json(frozen['files']['packages.json'])[host_id]
        self.transaction, self.fixture, self.package = checkpoint_inputs(
            result['checkpoint'], keys, original, previous, self.owner, sha, package, self.python)


def recover_reboot(root, site, host):
    with collection_lock(root / 'launch'):
        target = RebootHost(root, site, host)
        with target.restore(target.transaction) as pending:
            if pending:
                request = dict(schema=1, action='retire-after-reboot', transaction=target.fixture, lock=target.owner)
                proof = run(target, target.python, administrator_plain_btrfs_source(allow_reboot=True), request, admin=True)
                if (proof['transaction'] != target.fixture or proof['status'] != 'retired'
                        or proof['release']['kernel_loops'] != 0 or proof['release']['process_references'] != 0):
                    raise ValueError('The original Btrfs backing is unresolved.')
                atomic_json(target.output / 'retired-backing.json', target.binding | proof)
                cleanup = run(target, target.login, login_program(), target.check | {'action': 'cleanup', 'retired': True})
                if cleanup['clean'] is not True:
                    raise ValueError('The private temporary directory is unresolved.')
                atomic_json(target.output / 'temporary.json', cleanup)
                package = target.package
                if host == 'gentoo':
                    restore_transaction(target.transport, target.owner, target.identity.sudo, target.python,
                                        target.transaction, package['sha256'], 'V10')
                else:
                    restore_package(target, target.python, target.transaction,
                                    package | {'native': {'architecture': package['architecture']}})
                atomic_json(target.output / 'restoration.json', dict(restored=True, sha256=package['sha256']))
        return target.result
