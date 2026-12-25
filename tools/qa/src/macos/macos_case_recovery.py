"""Restore the private Mac installation after a verified storage case failure."""

import re
from hashlib import sha256
from inspect import getsource
from pathlib import Path

from lurker_lab.common.formats.macos_images import image_inventory
from lurker_lab.common.records import atomic_json, json_bytes, load_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.packages.retained_host import RetainedHost, run
from lurker_lab.suites.schema import digest
from .macos_guard import case_directory, guard_owner, trusted_path
from .macos_mutation import ROOT_MUTATE
from .macos_program import APPLE_FRAMEWORK
from .macos_state import disk_inventory


def closed_image(job, image, uid, sudo):
    import os
    from pathlib import Path
    import stat
    import subprocess

    job = case_directory(job)
    source = Path(image)
    prepared = source.name == 'payload'
    directory = source if prepared else source.parent
    mount = directory / ('mount' if prepared else 'backing' if source.name == 'backing.dmg' else 'mnt')
    if (directory != job / 'cases' / directory.parent.name / 'payload' or uid != os.getuid()
            or source.resolve(strict=True) != source or mount.resolve(strict=True) != mount):
        raise ValueError('The Mac storage case path changed.')
    for entry in (job, directory.parent, directory, mount):
        info = entry.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
            raise ValueError('The Mac case directory changed.')
    if list(mount.iterdir()) or os.path.ismount(mount):
        raise ValueError('The original mount directory must be empty and detached.')
    if prepared:
        empty = directory / 'source'
        info = empty.lstat()
        if (set(os.listdir(directory)) != {'mount', 'source'} or info.st_mode != 0o40700
                or info.st_uid != uid or os.path.ismount(empty) or list(empty.iterdir())):
            raise ValueError('The original option case must contain only empty directories.')
    else:
        info = source.lstat()
        if (source.name not in {'image.dmg', 'backing.dmg'} or info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_uid != uid):
            raise ValueError('The original image must be private and detached.')
    references = subprocess.run([sudo, '-n', '/usr/sbin/lsof', '-nP', '+D', str(job)],
                                capture_output=True, timeout=60)
    if references.returncode != 1 or references.stderr or references.stdout:
        raise ValueError('The original job still has open files.')
    return True


def recovery_inputs(target):
    bundle = target.bundle
    retained = set(bundle.json('host.json')['retained'])
    keys = {r['id']: r['key'] for r in target.plan['plan'] if r['host'] == 'macos'
            and (r['id'] in {'B05', 'B06'} or r['id'] in {'R03', 'R06', 'V08'} and Path(case_path(r['key'])).stem in retained)}
    if len(keys) != 3:
        raise ValueError('One retained Mac storage case is required.')
    selected, = keys.keys() - {'B05', 'B06'}
    names = {name: Path(case_path(key)).stem for name, key in keys.items()}

    def evidence(name, label):
        return bundle.json('evidence/' + names[name] + '-' + label + '.json')

    cases = {name: bundle.json(case_path(key)) for name, key in keys.items()}
    transaction = sha256((target.sha + '/' + keys['B05']).encode()).hexdigest()[:32]
    artifact = digest(cases['B05']['artifact_sha256'])
    install = evidence('B05', 'package-install-observation')
    probe = evidence('B06', 'package-probe-observation')
    python = evidence('B05', 'package-install-command')['argv'][2]
    if (cases['B05']['status'] != 'PASS' or cases[selected]['artifact_sha256'] != artifact
            or cases['B06']['status'] != 'FAIL' or [s['id'] for s in cases['B06']['steps']] != ['all-live-resources-closed']
            or retained != {names[selected], names['B06'], 'package-' + transaction, 'native-process-ownership'}
            or not re.fullmatch(re.escape(APPLE_FRAMEWORK) + r'3\.([0-9]{1,2})/bin/python3\.\1', python)
            or probe['global_installation_sha256'] != install['global_installation_sha256']):
        raise ValueError('The retained Mac installation is unresolved.')
    for record, action in ((install, 'install'), (probe, 'probe')):
        if (record['transaction'] != transaction or record['sha256'] != artifact or record['action'] != action
                or record['exit'] != 0 or record['stage'] != 'installed'
                or (action != 'probe' or selected != 'R03') and record['candidate_processes'] != []):
            raise ValueError('The original Mac application is unresolved.')
    case = cases[selected]
    if selected == 'R03':
        from .macos_folder_recovery import retained_mount
        claim = retained_mount(case, evidence, probe)
        return python, transaction, probe, claim['before'], claim
    if selected == 'V08':
        before = evidence('V08', 'storage-before')
        resources = evidence('V08', 'retained-resources')['resources']
        work = resources[0]['operation']
        if (keys[selected] != 'macos/V08/apple/apfs/inner/file/login-user/cli/passphrase/aes/default'
                or case['status'] != 'FAIL' or [(s['id'], s['status']) for s in case['steps']] != [
                    ('installed-artifact-match', 'PASS'), ('storage-inventory-readable', 'PASS'),
                    ('options-file-fixture-ready', 'FAIL')]
                or resources != [dict(kind='macos-option-fixture', operation=work, reason='protocol')]
                or not work.endswith('/cases/' + names['V08']) or before['valid'] is not True
                or before != evidence('V08', 'option-mounts-1-disks')
                or evidence('V08', 'options-file-fixture-ready-observation-error') != {
                    'problem': "[Errno 20] Not a directory: 'var'"}):
            raise ValueError('The Mac option case differs from the initial cache lookup failure.')
        return python, transaction, probe, before, work + '/payload'
    desktop = evidence('R06', 'desktop-input')
    observed = desktop['observations']
    before = evidence('R06', 'native-before')
    resources = evidence('R06', 'retained-resources')['resources']
    image = resources[0]['operation']
    if (case['status'] != 'FAIL' or case['steps'][-1]['id'] != 'open-append-input-completed'
            or case['steps'][-1]['status'] != 'FAIL' or any(s['status'] != 'PASS' for s in case['steps'][:-1])
            or desktop['status'] != 'failed' or desktop['cleanup'] != 'clean' or desktop['retained']
            or observed['normal_close_sent'] is not True or observed['desktop_exit'] != 0
            or resources != [dict(kind='macos-test-image', operation=image, reason='protocol')]
            or not image.endswith('/cases/' + names['R06'] + '/payload/image.dmg')
            or before['valid'] is not True or before != evidence('R06', 'before-ui-open-append')):
        raise ValueError('The original Mac desktop must close after its CLI write.')
    return python, transaction, probe, before, image


def verify_unstarted(owner, transaction, pid):
    """The installer exited before creating any protected transaction directory."""
    import re
    import subprocess

    if not re.fullmatch('[a-f0-9]{32}', transaction) or type(pid) is not int or pid < 2:
        raise ValueError('Invalid Mac preparation identity')
    active = guard_owner(owner)
    observed = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'lstart='], capture_output=True, timeout=10)
    if observed.returncode != 1 or observed.stdout or observed.stderr:
        raise ValueError('The Mac preparation process has no confirmed exit')
    for name in ('lab/macos-app-transactions', 'macos-apps', 'macos-app-inputs'):
        parent = active.parent.parent / name
        try:
            parent.lstat()
        except FileNotFoundError:
            continue
        trusted_path(parent, True)
        try:
            (parent / transaction).lstat()
        except FileNotFoundError:
            continue
        raise ValueError('The Mac preparation has a protected transaction')
    return True


def unstarted_preparation(target):
    bundle = target.bundle
    row, = (r for r in target.plan['plan'] if r['host'] == 'macos' and r['id'] == 'B05')
    key = row['key']
    prefix = Path(case_path(key)).stem
    transaction = sha256((target.sha + '/' + key).encode()).hexdigest()[:32]
    base = 'evidence/' + prefix + '-'
    retained = dict(kind='native-package-state', action='prepare', transaction=transaction, reason='protocol')
    receipt = bundle.json(case_path(key))
    command = bundle.json(base + 'package-prepare-command.json')
    observed = bundle.json(base + 'package-prepare-observation.json')
    python = command['argv'][2]
    if (target.grants or bundle.json('host.json')['retained'] != [prefix, 'native-process-ownership']
            or bundle.json(base + 'retained-resources.json') != {'resources': [retained]}
            or receipt['status'] != 'FAIL' or [(s['id'], s['status']) for s in receipt['steps']] != [
                ('initial-installation-restorable', 'FAIL')]
            or {name for name in bundle.files if name.endswith('-command.json')} != {base + 'package-prepare-command.json'}
            or observed.get('ready') is not False or observed.get('uncertain') is not True
            or command['status'] != 'completed' or command['exit'] != 1 or command['retained'] is not False
            or command['argv'][:7] != [target.identity.sudo, '-n', python, '-I', '-S', '-B', '-c']
            or not re.fullmatch(re.escape(APPLE_FRAMEWORK) + r'3\.([0-9]{1,2})/bin/python3\.\1', python)):
        raise ValueError('The Mac package preparation is unresolved')
    return transaction, python, command['process']['pid']


def recover_image(root, site):
    target = RetainedHost(root, site, 'macos', allow_failed_install=True)
    if target.failed_install:
        from .macos_fixed import BASE_SOURCE
        transaction, python, pid = unstarted_preparation(target)
        with target.restore(transaction) as pending:
            if pending:
                program = BASE_SOURCE + '\n' + getsource(verify_unstarted) + (
                    '\nimport sys\nprint(json.dumps(verify_unstarted(**json.load(sys.stdin))))')
                packet = dict(owner=target.owner, transaction=transaction, pid=pid)
                if run(target, python, program, packet, admin=True) is not True:
                    raise ValueError('Cannot confirm the absence of a Mac installation')
        return target.result
    python, transaction, probe, before, image = recovery_inputs(target)

    def query(argv, data=None):
        result = target.transport.run(argv, data=data, timeout=120, check=False)
        if result.returncode or result.stderr:
            raise ValueError('The Mac release check failed for ' + Path(argv[0]).name)
        return result.stdout

    with target.restore(transaction) as pending:
        if pending:
            if isinstance(image, dict):
                from .macos_folder_recovery import check_references, release_mount
                if 'fence' in image:
                    check_references(target, transaction, probe, image['binding']['monitor']['pid'])
                image = release_mount(target, root, image)
            program = ('import json,sys\n' + getsource(case_directory) + '\n' + getsource(closed_image)
                       + '\nprint(json.dumps(closed_image(*json.load(sys.stdin))))')
            request = [str(target.job), image, target.identity.uid, target.identity.sudo]
            if load_json(query([python, '-I', '-S', '-B', '-c', program], json_bytes(request))) is not True:
                raise ValueError('The original Mac image still has open references.')
            images = image_inventory(query(['/usr/bin/hdiutil', 'info', '-plist']))
            disks = disk_inventory(query(['/usr/sbin/diskutil', 'list', '-plist']))
            if images != before['images'] or disks != before['disks']:
                raise ValueError('The native Mac image or disk inventory changed.')
            attempt = sha256((transaction + '/recover/restore').encode()).hexdigest()[:32]
            request = dict(schema=1, lock=target.owner, transaction=transaction, action='restore', attempt=attempt)
            result = load_json(query([target.identity.sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_MUTATE],
                                     json_bytes(request)))
            expected = probe | dict(action='restore', attempt=attempt, stage='restored', files=None,
                                    candidate_processes=[], initial_restored=True)
            if result != expected:
                raise ValueError('The Mac installation has not returned to its initial state.')
            atomic_json(target.output / 'restoration.json', result)
    return target.result
