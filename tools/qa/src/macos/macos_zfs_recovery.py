"""Recover an interrupted Apple ZFS create before any pool identity was published."""

from inspect import getsource
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json
from ..classification import case_path
from ..packages.retained_host import GRANT_TOOLS, run
from ..schema import timestamp
from .macos_image_evidence import owned_whole_image_device
from .macos_image_storage import APPLE_FOREIGN_IMAGE_BYTES


def interrupted_create(target, case, evidence, probe):
    grant, = target.grants
    recipe = target.recipes[grant['recipe_sha256']]
    stem = Path(case_path(case['key'])).stem
    terminal = evidence('V01', 'create-terminal')
    before = evidence('V01', 'native-before')
    observed = evidence('V01', 'final-inventory')
    added, = (row for row in observed['images'] if row not in before['images'])
    image = Path(added['image'])
    stage, payload = image.parents[:2]
    vault = str(payload / 'vault.dmg')
    device = owned_whole_image_device(observed, before, str(image), APPLE_FOREIGN_IMAGE_BYTES)
    creator = terminal['process']['pid']
    name = re.fullmatch(rf'\.lurker-{creator}-([0-9]{{1,20}})-[0-9]{{1,2}}', stage.name)
    if (case['key'] != 'macos/V01/apple/zfs/inner/file/login-user/cli/passphrase/aes/default'
            or grant['key'] != case['key'] or recipe['operation'] != 'macos-image-storage'
            or recipe['cleanup'] != 'release-owned-storage' or case['status'] != 'FAIL' or case['reason'] != 'timeout'
            or case['cleanup'] != 'retained' or [(s['id'], s['status']) for s in case['steps']] != [
                ('installed-artifact-match', 'PASS'), ('pinned-inputs-match', 'PASS'), ('native-inventory-readable', 'PASS'),
                ('native-openzfs-tools-ready', 'PASS'), ('create-terminal-protocol', 'FAIL')]
            or name is None or not timestamp(terminal['started']).timestamp() <= int(name[1]) / 1e9
            <= timestamp(terminal['deadline']).timestamp()
            or image.name != 'container.dmg' or not str(payload).endswith(f'/cases/{stem}/payload')
            or not image.is_absolute() or str(image) != added['image'] or added['devices'][0]['mount'] is not None
            or before['valid'] is not True or observed['valid'] is not True or observed != evidence('V01', 'released-inventory')
            or terminal['status'] != 'timeout' or terminal['exit'] != -15 or terminal['protocol_error'] != 'deadline'
            or terminal['prompts'] != 2 or terminal['retained'] is not False or terminal['terminal_eof'] is not True
            or terminal['argv'] != [probe['path'], 'create', '--method', 'apple', '--filesystem', 'zfs', vault, '--size=512MiB']
            or terminal['log'] != str(payload.parent / 'create/observed.log')
            or evidence('V01', 'image-cleanup') != dict(clean=False, problem='native-image-ownership-unresolved')
            or evidence('V01', 'retained-resources')['resources'] != [
                dict(kind='macos-test-image', reason='protocol', operation=vault)]):
        raise ValueError('The interrupted Apple ZFS create has no unique staged image.')
    prefix = f'logs/{stem}-zfs-before-'
    mounts = target.bundle.read(prefix + 'mounts.txt').decode()
    if not mounts.strip() or target.bundle.read(prefix + 'pools.txt'):
        raise ValueError('Recovery requires the original mount table and no imported pools.')
    return dict(action='recover-apple-zfs', grant=grant, image=str(image), device=device, terminal=terminal,
                before=before, attached=observed, mounts=sorted(mounts.splitlines()),
                programs=evidence('V01', 'native-openzfs-tools'), sudo=target.identity.sudo)


def stopped_tree(processes, terminal):
    """The old guardian never bound the privileged descendants. Never signal them by name or PID."""
    from pathlib import Path
    seen = set()
    for line in processes.splitlines():
        pid, name = line.strip().split(None, 1)
        if not pid.isdecimal() or int(pid) in seen or not name:
            raise ValueError('Ambiguous Mac process inventory.')
        seen.add(int(pid))
        if Path(name).name in {'sudo', 'zpool', 'diskutil'}:
            return False
    if 1 not in seen:
        raise ValueError('Incomplete Mac process inventory.')
    return not any(terminal[key]['pid'] in seen for key in ('guardian', 'process'))


def release_create(request):
    import fcntl
    import os
    import subprocess
    from lurker_lab.common.formats.macos_images import image_inventory
    from lurker_lab.common.recipes.pkg_inputs import administrator_file
    from lurker_lab.common.records import atomic_json, bounded_regular_file, load_json
    from lurker_lab.suites.macos.macos_guardian_evidence import private_session, registry_sessions, session_path
    from lurker_lab.suites.macos.macos_image_case import image_identity
    from lurker_lab.suites.macos.macos_state import disk_inventory
    from lurker_lab.suites.resources import directory_id, retained_grant

    work, record = retained_grant(**request['grant'])
    image, device = Path(request['image']), request['device']
    payload, stage = work / 'payload', image.parent
    terminal = request['terminal']

    def read(name):
        return load_json(bounded_regular_file(work / 'create' / (name + '.json'), 65536))

    intent = read('intent')
    if (stage.parent != payload or directory_id(payload) != record['trees']['payload']
            or read('observation') != terminal or read('guardian') != terminal['guardian']
            or read('child') != terminal['process'] or intent['argv'] != terminal['argv']
            or intent['cwd'] != str(work) or intent['deadline'] != terminal['deadline']
            or read('result') | dict(argv=terminal['argv'], log=terminal['log']) != terminal):
        raise ValueError('The staged Mac image differs from its original grant.')

    def query(*argv, expected=0):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=35)
        if result.returncode != expected or result.stderr or len(result.stdout) > 16 * 1024**2:
            raise ValueError('Mac recovery has an unresolved native observation.')
        return result.stdout

    def idle():
        # Read the process names as the login account, without creating a sudo process of our own.
        return stopped_tree(query('/bin/ps', '-A', '-ww', '-c', '-o', 'pid=', '-o', 'command=').decode(), terminal)

    def inventory():
        return dict(schema=1, valid=True, images=image_inventory(query('/usr/bin/hdiutil', 'info', '-plist')),
                    disks=disk_inventory(query('/usr/sbin/diskutil', 'list', '-plist')))

    def zfs(tool, *args, expected=0):
        path, digest = request['programs'][tool]
        executable, _ = administrator_file('/usr/local/zfs/bin/' + tool, digest)
        if executable != path:
            raise ValueError('The original OpenZFS executable changed.')
        return query(request['sudo'], '-n', '--', executable, *args, expected=expected)

    def unchanged():
        return (not zfs('zpool', 'list', '-H', '-o', 'name,guid')
                and sorted(query('/sbin/mount').decode().splitlines()) == request['mounts'])

    if not idle():
        return {'held': 'process'}
    if (set(os.listdir(payload)) != {'plain', stage.name} or directory_id(stage)['device'] != record['trees']['payload']['device']
            or set(os.listdir(stage)) != {'container.dmg', 'zfs-initialize'}):
        raise ValueError('Unexpected Apple image staging contents.')
    for directory in (payload / 'plain', stage / 'zfs-initialize'):
        if directory_id(directory)['device'] != record['trees']['payload']['device'] or any(directory.iterdir()):
            raise ValueError('A staging directory changed or became occupied.')
    uid = os.getuid()
    identity = image_identity(image, uid)
    journal = session_path(identity)
    entry = journal / 'session.json'
    marker = work / 'zfs-release.json'
    attempt = work / 'zfs-detach.json'
    proof = dict(grant=request['grant']['sha256'], image=list(identity), device=device)
    lock = os.open(journal.parent / 'lock', os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(lock)
        if info.st_uid != uid or info.st_nlink != 1 or info.st_mode != 0o100600:
            raise ValueError('Unsafe Mac filesystem registry lock.')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        retried = os.path.lexists(marker)
        if retried and load_json(bounded_regular_file(marker, 1024)) != proof:
            raise ValueError('The Mac attachment release proof changed.')
        if not retried or os.path.lexists(journal):
            session = private_session(journal)
            original = entry.lstat()
            expected = dict(apple=True, source=str(image), image=str(image), source_dev=identity[0], source_ino=identity[1],
                            image_dev=identity[0], image_ino=identity[1], kind='Zfs', native_device=device,
                            mountpoint=str(stage / 'zfs-initialize'), pid=0, process_start='', auxiliary_mount='',
                            readonly=False, mount_identity=None, mount_dev=None, zfs_pool=None, guardian=None)
            if (registry_sessions() != [journal.name] or os.listdir(journal) != ['session.json']
                    or any(key not in session or session[key] != value for key, value in expected.items())):
                raise ValueError('The original staged ZFS session changed.')
        if os.path.lexists(attempt):
            if load_json(bounded_regular_file(attempt, 1024)) != proof:
                raise ValueError('The original Mac detach attempt changed.')
        elif retried:
            raise ValueError('The Mac release proof lacks an original detach attempt.')
        else:
            if inventory() != request['attached'] or not idle():
                return {'held': 'attachment'}
            if not unchanged():
                return {'held': 'pool'}
            labels = zfs('zdb', '-l', device, expected=2)
            if labels.splitlines() != [f'failed to unpack label {i}'.encode() for i in range(4)]:
                return {'held': 'pool'}
            if (query(request['sudo'], '-n', '/usr/sbin/lsof', '-nP', device, device.replace('/disk', '/rdisk'), expected=1)
                    or not unchanged() or not idle() or inventory() != request['attached']
                    or image_identity(image, uid) != identity or private_session(journal) != session):
                return {'held': 'attachment'}
            # Only an unmounted, unlabelled whole virtual disk may reach this ordinary detach.
            atomic_json(attempt, proof)
            subprocess.run(['/usr/bin/hdiutil', 'detach', device], stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=45, check=True)
        if (inventory() != request['before'] or not idle() or not unchanged()
                or image_identity(image, uid) != identity or query(
                    request['sudo'], '-n', '/usr/sbin/lsof', '-nP', '+D', str(work.parent.parent), expected=1)):
            return {'held': 'attachment'}
        if not retried:
            atomic_json(marker, proof)
        if os.path.lexists(journal):
            if private_session(journal) != session or not os.path.samestat(entry.lstat(), original):
                raise ValueError('The original staged session changed during release.')
            entry.unlink()
            journal.rmdir()
        if registry_sessions():
            raise ValueError('The original Mac filesystem registry is unresolved.')
    finally:
        os.close(lock)
    return dict(detached=True, device=device)


def release_staged_image(target, claim):
    program = GRANT_TOOLS + getsource(stopped_tree) + '\n' + getsource(release_create) + (
        '\nprint(json.dumps(release_create(request)))')
    packet = claim | dict(tools=target.request['tools_path'], tools_sha256=target.request['tools_sha256'])
    proof = run(target, target.request['python'], program, packet, timeout=360)
    if proof != dict(detached=True, device=claim['device']):
        reasons = {'process': 'A sudo, zpool, diskutil or original terminal process remains. No signal was sent.',
                   'pool': 'The interrupted ZFS pool has no verified release.',
                   'attachment': 'The staged image attachment or its references changed.'}
        raise ValueError(reasons.get(proof.get('held'), 'The staged image release is unresolved.'))
    atomic_json(target.output / 'staged-image.json', target.binding | proof)
