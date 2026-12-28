"""Protected E11 runtime preparation, inspection and unstarted-root retirement."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import stat

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.elf_runtime import MAX_FILE, file_identity
from .file_discovery import absent_candidates
from .isolation_files import copy_runtime_file
from .isolation_input import public_input_bytes, seed_public_input
from .isolation_devices import create_file_devices, device_tree_records, native_file_devices
from .isolation_devfs import (PREVIOUS_ROOT_BASE, ROOT_BASE, devfs_view, inspect_devfs_lease, inspect_file_devfs,
                              parse_device_mounts, prepare_file_devfs, retire_file_devfs)
from .isolation_references import root_references
from .isolation_spec import validate_isolation_spec
from .isolation_authority import guard_owner, root_directory, root_path
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.checks.native_probe import native_query


def root_record(path):
    path = root_path(path)
    info = path.stat()
    if info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or not 1 <= info.st_size <= 2 * 1024 * 1024:
        raise ValueError('isolated root journal record has an unsafe mode, count or size')
    return load_json(path.read_bytes())


def root_tree(root, devices=None, devfs=None, unprepared_devfs=False):
    """Seal runtime and optional fixed public input before any private operation."""
    selected_devices = device_tree_records([] if devices is None else devices)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        original = os.fstat(descriptor)
        entries = []
        def collect(name, info, current=None, leaf=None):
            if name == '/dev' and devfs is not None:
                if unprepared_devfs:
                    observed = {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
                                'uid': info.st_uid, 'gid': info.st_gid}
                    if observed != {key: devfs['mounted'][key] for key in observed}:
                        raise ValueError('incomplete private devfs changed its original mounted inode')
                    entries.append({'path': '/dev', **observed})
                else:
                    entries.append(devfs_view(root, devfs))
                return
            if info.st_dev != original.st_dev:
                raise ValueError('isolated root contains an unexpected filesystem')
            record = {'path': name, 'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
                      'uid': info.st_uid, 'gid': info.st_gid, 'links': info.st_nlink}
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1 or info.st_size > MAX_FILE:
                    raise ValueError('isolated root regular file exceeds its observation bound')
                incoming = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
                try:
                    opened = os.fstat(incoming)
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise ValueError('isolated root file changed before observation')
                    digest, offset = hashlib.sha256(), 0
                    while offset < info.st_size:
                        data = os.pread(incoming, min(1024 * 1024, info.st_size - offset), offset)
                        if not data:
                            raise ValueError('isolated root file ended during observation')
                        digest.update(data)
                        offset += len(data)
                    after = os.fstat(incoming)
                    if file_identity(after) != file_identity(info):
                        raise ValueError('isolated root file changed during observation')
                    record.update(bytes=info.st_size, sha256=digest.hexdigest())
                finally:
                    os.close(incoming)
            elif stat.S_ISCHR(info.st_mode) and name in selected_devices:
                expected = selected_devices[name]
                if any(record[key] != expected[key] for key in record if key != 'path') or info.st_rdev != expected['rdev']:
                    raise ValueError('isolated file device differs from its created identity')
                record['rdev'] = info.st_rdev
            elif not stat.S_ISDIR(info.st_mode):
                raise ValueError('unstarted isolated root contains a link or special entry')
            entries.append(record)
            if len(entries) > 2048:
                raise ValueError('isolated root exceeds its entry bound')
        collect('/', original)
        def error(_):
            raise ValueError('isolated root directory observation is incomplete')
        for relative, directories, files, current in os.fwalk('.', dir_fd=descriptor, follow_symlinks=False, onerror=error):
            if relative.count(os.sep) > 32:
                raise ValueError('isolated root exceeds its directory depth bound')
            for name in directories + files:
                path = '/' + (relative[2:] + '/' if relative != '.' else '') + name
                collect(path, os.stat(name, dir_fd=current, follow_symlinks=False), current, name)
            if relative == '.' and devfs is not None and 'dev' in directories:
                directories.remove('dev')
        if {record['path'] for record in entries if 'rdev' in record} != set(selected_devices):
            raise ValueError('isolated file device inventory differs from its complete selection')
        return sorted(entries, key=lambda record: record['path'])
    finally:
        os.close(descriptor)


def prepare_process(journal):
    result = native_query(journal, 'prepare-self', ['/bin/ps', '-p', str(os.getpid()), '-o', 'lstart='], timeout=10, limit=4096)
    signature = Path(result['stdout']['path']).read_text().strip()
    if result['exit'] != 0 or result['stderr']['bytes'] != 0 or not signature or len(signature) > 128:
        raise ValueError('isolated root preparation has no native process identity')
    return {'pid': os.getpid(), 'signature': signature, 'signature_tz': 'UTC'}


def inspect_prepared(journal, claim):
    prepared = root_record(journal / 'prepared.json')
    root = root_path(journal / 'root', True)
    if prepared.get('devfs') is not None:
        inspect_file_devfs(journal, root, prepared['devfs'])
    if (prepared['transaction'] != claim['transaction'] or prepared['lock'] != claim['lock']
            or prepared['specification_sha256'] != hashlib.sha256(json.dumps(claim['specification'], sort_keys=True).encode()).hexdigest()
            or root_tree(root, prepared.get('devices', []), prepared.get('devfs')) != prepared['tree']):
        raise ValueError('isolated root or prepared journal differs from its original identity')
    missing = absent_candidates(root, claim['specification']['missing'], claim['specification']['search_path'])
    if not missing['absent']:
        raise ValueError('isolated root no longer excludes the selected dependency')
    return prepared


def prepare_root(journal, request):
    if (journal / 'retired.json').exists() or (journal / 'retire.intent.json').exists() or (journal / 'runs').exists():
        raise ValueError('isolated root transaction cannot be prepared after retirement or execution')
    if (journal / 'prepared.json').exists():
        return inspect_prepared(journal, request)
    if (journal / 'prepare.intent.json').exists() or os.path.lexists(journal / 'root'):
        raise ValueError('isolated root preparation is uncertain; observe its original process')
    process = prepare_process(journal)
    save_record(journal / 'prepare.intent.json', {'schema': 1, 'transaction': request['transaction'], 'process': process})
    root = journal / 'root'
    root.mkdir(mode=0o700)
    created = root.lstat()
    save_record(journal / 'root-created.json', {'schema': 1, 'transaction': request['transaction'], 'process': process,
                'root': {'device': created.st_dev, 'inode': created.st_ino}, 'lock': request['lock']})
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    devices = []
    devfs = None
    public_input = None
    try:
        copies = [copy_runtime_file(descriptor, record, request['lock']['uid']) for record in request['specification']['files']]
        account = pwd.getpwuid(request['lock']['uid'])
        work = root / 'work'
        work.mkdir(mode=0o700)
        for name in ('home', 'tmp', 'payload'):
            path = work / name
            path.mkdir(mode=0o700)
            path.chmod(0o700)
            os.chown(path, account.pw_uid, account.pw_gid)
        work.chmod(0o700)
        os.chown(work, account.pw_uid, account.pw_gid)
        if request['specification']['schema'] == 3:
            public_input = seed_public_input(descriptor, request['specification']['public_input'], account.pw_uid, account.pw_gid)
        if request['specification'].get('io_profile') == 'file':
            if platform.system() in {'FreeBSD', 'DragonFly'}:
                devfs = prepare_file_devfs(journal, root)
            else:
                devices = create_file_devices(descriptor)
        os.fchmod(descriptor, 0o755)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    selection = validate_isolation_spec(request['specification'], request['lock']['uid'])
    missing = absent_candidates(root, selection['missing'], request['specification']['search_path'])
    present = absent_candidates(root, selection['present_backend'], request['specification']['search_path'])
    if not missing['absent'] or present['present'] != selection['present_candidates']:
        raise ValueError('prepared isolated root has a different dependency selection')
    result = {'schema': 1, 'state': 'prepared-unstarted', 'transaction': request['transaction'], 'lock': request['lock'],
              'root': str(root), 'specification_sha256': hashlib.sha256(json.dumps(request['specification'], sort_keys=True).encode()).hexdigest(),
              'process': process, 'copies': copies, 'missing': missing, 'present': present, 'tree': root_tree(root, devices, devfs)}
    if devices:
        result['devices'] = devices
    if devfs is not None:
        result['devfs'] = devfs
    if public_input is not None:
        result['public_input'] = public_input
    save_record(journal / 'prepared.json', result)
    return result


def retire_unstarted_root(journal, claim):
    if (journal / 'retired.json').exists():
        if os.path.lexists(journal / 'root'):
            raise ValueError('retired isolated root was recreated')
        return root_record(journal / 'retired.json')
    if (journal / 'runs').exists() or (journal / 'retire.intent.json').exists():
        raise ValueError('isolated root execution or retirement ownership requires reconciliation')
    prepared = inspect_prepared(journal, claim)
    original = prepared['process']
    attempt = len(list(journal.glob('retire-worker-*')))
    if attempt >= 64:
        raise ValueError('isolated root retirement observation exceeds its retry bound')
    observed = native_query(journal, 'retire-worker-' + str(attempt),
                            ['/bin/ps', '-p', str(original['pid']), '-o', 'lstart='], timeout=10, limit=4096)
    signature = Path(observed['stdout']['path']).read_text().strip()
    absent = observed['exit'] == 1 and not signature and observed['stderr']['bytes'] == 0
    replaced = observed['exit'] == 0 and signature and signature != original['signature'] and observed['stderr']['bytes'] == 0
    if not (absent or replaced):
        raise ValueError('isolated root original preparation process is live or uncertain')
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError('native root retirement requires descriptor-based removal')
    process_proof = {'original': original, 'state': 'absent' if absent else 'replaced'}
    save_record(journal / 'retire.intent.json', {'schema': 1, 'transaction': claim['transaction'],
                                                'root': prepared['tree'][0], 'preparation_process': process_proof})
    if prepared.get('devfs') is not None:
        retire_file_devfs(journal, journal / 'root', prepared['devfs'])
    shutil.rmtree(journal / 'root')
    if os.path.lexists(journal / 'root'):
        raise ValueError('owned unstarted root retirement did not finish')
    result = {'schema': 1, 'state': 'retired-unstarted', 'transaction': claim['transaction'], 'lock': claim['lock'],
              'root_absent': True, 'execution_started': False, 'preparation_process': process_proof}
    save_record(journal / 'retired.json', result)
    return result


def incomplete_devfs(journal, root):
    """Require the original receipt or the four protected DragonFly mount records."""
    receipt = journal / 'device-mounted.json'
    if (os.path.lexists(receipt) or platform.system() != 'DragonFly'
            or journal.parent != Path(PREVIOUS_ROOT_BASE)):
        return root_record(receipt)
    lease = root_record(journal / 'device.intent.json')
    point = root_path(root / 'dev', True)
    rules = root_path(journal / 'device-rules.conf')
    info = point.lstat()
    if (lease['system'] != 'DragonFly' or lease['target'] != str(point)
            or lease['sources'] != native_file_devices() or info.st_dev == root.stat().st_dev
            or lease['underlying']['device'] != root.stat().st_dev):
        raise ValueError('The incomplete device mount has a different target or device.')

    def probe(index, argv):
        directory = journal / ('device-probe-' + str(index))
        record = root_record(directory / 'result.json')
        data = root_path(directory / 'stdout').read_bytes()
        if (record['process']['argv'] != argv or record['exit'] != 0 or record['stderr']['bytes']
                or record['stdout']['sha256'] != hashlib.sha256(data).hexdigest()):
            raise ValueError('The original device operation is unverified.')
        return data.decode()

    inventory = ['/sbin/mount', '-p']
    before = parse_device_mounts(probe(0, inventory))
    probe(1, ['/sbin/mount', '-t', 'devfs', 'devfs', str(point)])
    probe(2, ['/sbin/devfsctl', '-a', '-f', str(rules), '-m', str(point)])
    after = parse_device_mounts(probe(3, inventory))
    mount = dict(source='devfs', type='devfs', options='rw', target=str(point)[:79])
    if (any(r['target'].startswith(str(journal)+'/') for r in before)
            or [r for r in after if r['target'].startswith(str(journal)+'/')] != [mount]):
        raise ValueError('The original device mount is absent or ambiguous.')
    return dict(lease, mount=mount, rules=rules.read_text(), mounted=dict(
        device=info.st_dev, inode=info.st_ino, mode=info.st_mode, uid=info.st_uid, gid=info.st_gid))


def retire_unprepared_root(journal, claim, device_preparation=False):
    """Reconcile an unexecuted ordinary tree and explicitly its original device lease."""
    from pathlib import PurePosixPath

    if (journal / 'retired.json').exists():
        if os.path.lexists(journal / 'root'):
            raise ValueError('retired incomplete root was recreated')
        return root_record(journal / 'retired.json')
    forbidden = ('prepared.json', 'runs', 'retire.intent.json') + (() if device_preparation else ('device.intent.json',))
    if any((journal / name).exists() for name in forbidden):
        raise ValueError('incomplete root has preparation, execution or device ownership requiring reconciliation')
    created, intended = root_record(journal / 'root-created.json'), root_record(journal / 'prepare.intent.json')
    if (created['transaction'] != claim['transaction'] or created['lock'] != claim['lock']
            or intended['transaction'] != claim['transaction'] or created['process'] != intended['process']):
        raise ValueError('incomplete root changed its original creation identity')
    original = created['process']
    def query(argv):
        number = len(list(journal.glob('incomplete-probe-*')))
        if number >= 4096:
            raise ValueError('incomplete root observation exceeds its bound')
        value = native_query(journal, 'incomplete-probe-' + str(number), argv, timeout=60, limit=8*1024*1024)
        return {'exit': value['exit'], 'stdout': Path(value['stdout']['path']).read_text(),
                'stderr': Path(value['stderr']['path']).read_text()}
    observed = query(['/bin/ps', '-p', str(original['pid']), '-o', 'lstart='])
    signature = observed['stdout'].strip()
    absent = observed == {'exit': 1, 'stdout': '', 'stderr': ''}
    replaced = observed['exit'] == 0 and signature and signature != original['signature'] and not observed['stderr']
    if not (absent or replaced):
        raise ValueError('incomplete root original preparer is live or uncertain')
    root = root_path(journal / 'root', True)
    devfs = incomplete_devfs(journal, root) if device_preparation else None
    if devfs is not None:
        if devfs['target'] != str(root/'dev'):
            raise ValueError('incomplete private devfs changed its original target')
        inspect_devfs_lease(journal, root, devfs)
    tree = root_tree(root, devfs=devfs, unprepared_devfs=device_preparation)
    if {key: tree[0][key] for key in ('device', 'inode')} != created['root']:
        raise ValueError('incomplete root differs from its original created inode')
    files = {record['path']: record for record in claim['specification']['files']}
    work = {'/work', '/work/home', '/work/tmp', '/work/payload'}
    directories = {'/', '/dev', *work}
    for name in files:
        directories.update(str(path) for path in PurePosixPath(name).parents)
    public_data = (public_input_bytes(claim['specification']['public_input'])
                   if claim['specification'].get('schema') == 3 else None)
    for record in tree:
        mode, name = record['mode'], record['path']
        if stat.S_ISDIR(mode):
            if name == '/dev' and devfs is not None:
                continue
            expected_uid = claim['lock']['uid'] if name in work else 0
            if name not in directories or record['uid'] != expected_uid or stat.S_IMODE(mode) not in ({0o700} if name in work else {0o700, 0o755}):
                raise ValueError('incomplete root contains an unexpected directory or owner')
        elif name == '/work/payload/input.pdf' and public_data is not None:
            if (not stat.S_ISREG(mode) or record['uid'] not in {0, claim['lock']['uid']} or record['links'] != 1
                    or stat.S_IMODE(mode) != 0o600 or record['bytes'] > len(public_data)
                    or record['sha256'] != hashlib.sha256(public_data[:record['bytes']]).hexdigest()):
                raise ValueError('incomplete root contains a changed public input copy')
        elif (name not in files or record['uid'] != 0 or record['links'] != 1
              or stat.S_IMODE(mode) not in {0o600, 0o755} or record['bytes'] > files[name]['identity']['bytes']
              or (record['bytes'] == files[name]['identity']['bytes'] and record['sha256'] != files[name]['sha256'])):
            raise ValueError('incomplete root contains an unexpected runtime file or changed complete copy')
    references = root_references(root, [str(root / record['path'].lstrip('/')) for record in tree], query, platform.system())
    if references['processes'] or root_tree(root, devfs=devfs, unprepared_devfs=device_preparation) != tree:
        raise ValueError('incomplete root is live or changed during its retirement observation')
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError('incomplete root retirement requires descriptor-based removal')
    save_record(journal / 'retire.intent.json', {'schema': 1, 'transaction': claim['transaction'],
                'root': created['root'], 'references': references, 'preparation_process': original})
    if devfs is not None:
        retire_file_devfs(journal, root, devfs, unprepared=True)
        after = root_tree(root)
        if [entry for entry in after if entry['path'] != '/dev'] != [entry for entry in tree if entry['path'] != '/dev']:
            raise ValueError('incomplete ordinary runtime changed during device retirement')
    shutil.rmtree(root)
    if os.path.lexists(root):
        raise ValueError('incomplete root retirement did not finish')
    result = {'schema': 1, 'state': 'retired-unprepared', 'transaction': claim['transaction'], 'lock': claim['lock'],
              'root_absent': True, 'execution_started': False, 'references': references}
    save_record(journal / 'retired.json', result)
    return result


def root_operation(request):
    if (not isinstance(request, dict) or request.get('action') not in {'prepare', 'inspect', 'retire-unstarted', 'startup', 'retire-startup', 'retire-unprepared', 'retire-device-preparation'}
            or set(request) != ({'schema', 'action', 'transaction', 'lock', 'specification'} if request.get('action') == 'prepare'
                                else {'schema', 'action', 'transaction', 'lock'})
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('invalid isolated root administrator request')
    guard_owner(request['lock'])
    if request['action'] == 'prepare':
        validate_isolation_spec(request['specification'], request['lock']['uid'])
        if request['specification']['system'] != platform.system():
            raise ValueError('isolated root specification differs from its native system')
        base = root_directory(ROOT_BASE, 0o700)
        journal = root_directory(base / request['transaction'], 0o700)
    else:
        base = Path(ROOT_BASE)
        if (request['action'] == 'retire-device-preparation' and platform.system() == 'DragonFly'
                and not os.path.lexists(base / request['transaction'])):
            base = Path(PREVIOUS_ROOT_BASE)
        if request['action'] == 'inspect' and not os.path.lexists(base):
            root_path(base.parent, True)
            return {'schema': 1, 'state': 'absent', 'transaction': request['transaction'], 'lock': request['lock']}
        root_path(base, True)
        if request['action'] == 'inspect' and not os.path.lexists(base / request['transaction']):
            return {'schema': 1, 'state': 'absent', 'transaction': request['transaction'], 'lock': request['lock']}
        journal = root_path(base / request['transaction'], True)
    if stat.S_IMODE(journal.stat().st_mode) != 0o700:
        raise ValueError('isolated root journal is not private')
    descriptor = os.open(journal / 'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a+b') as guard:
        info = os.fstat(guard.fileno())
        if info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('isolated root guard has an invalid owner or mode')
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = journal / 'claim.json'
        if not path.exists():
            if request['action'] != 'prepare':
                raise ValueError('isolated root has no original preparation claim')
            save_record(path, request)
        claim = root_record(path)
        if claim['lock'] != request['lock'] or claim['transaction'] != request['transaction']:
            raise ValueError('isolated root request changed its original machine owner')
        if request['action'] == 'prepare':
            if claim != request:
                raise ValueError('isolated root preparation changed its original specification')
            return prepare_root(journal, request)
        if request['action'] == 'retire-unstarted':
            return retire_unstarted_root(journal, claim)
        if request['action'] == 'startup':
            return run_startup(journal, claim)
        if request['action'] == 'retire-startup':
            return retire_startup_root(journal, claim)
        if request['action'] == 'retire-unprepared':
            return retire_unprepared_root(journal, claim)
        if request['action'] == 'retire-device-preparation':
            return retire_unprepared_root(journal, claim, device_preparation=True)
        if (journal / 'retired.json').exists():
            return retire_unstarted_root(journal, claim)
        if not (journal / 'prepared.json').exists() and (journal / 'root-created.json').exists():
            return {'schema': 1, 'state': 'preparation-uncertain', 'transaction': claim['transaction'], 'lock': claim['lock'],
                    'process': root_record(journal / 'root-created.json')['process'],
                    'device_mounted': (journal / 'device-mounted.json').exists()}
        if (journal / 'runs').exists():
            inspect_prepared(journal, claim)
            if (journal / 'runs/startup/result.json').exists():
                return root_record(journal / 'runs/startup/result.json')
            return {'schema': 1, 'state': 'startup-uncertain', 'transaction': claim['transaction'], 'lock': claim['lock']}
        return inspect_prepared(journal, claim)


def run_startup(journal, claim):
    # Library entry point only. The privileged source embeds the actual function
    # rather than this import of a mutable project package.
    from .isolation_startup import run_startup as operation
    return operation(journal, claim)


def retire_startup_root(journal, claim):
    from .isolation_startup import retire_startup_root as operation
    return operation(journal, claim)
