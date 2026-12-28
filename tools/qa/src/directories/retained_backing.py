"""Resume a V02 reference check only after the native backing was unmounted."""

from hashlib import sha256
from inspect import getsource
from pathlib import Path
import re

from ..packages.retained_host import GRANT_TOOLS, run


def backing_retry(target, case, evidence, artifact):
    host = target.owner['host_id']
    filesystem, base, operation, problem, failed, interpreter = {
        'opensuse': ('ntfs', 'plain-ntfs', 'linux-directory-lifecycle',
                     'native encrypted source is still attached to a kernel loop', 'plain-ntfs-retired', '/usr/bin'),
        'openbsd': ('ufs2', 'obd', 'openbsd-preferences',
                    'OpenBSD mapped-file inventory is unavailable for a live process', 'write-exit', '/usr/local/bin'),
    }[host]
    grant, = target.grants
    recipe = target.recipes[grant['recipe_sha256']]
    transaction = sha256((target.owner['token'] + case['key']).encode()).hexdigest()[:32]
    root = Path('/srv/build/lurker/protected/lab') / base / transaction
    resource = dict(kind=host + '-preferences-backing', reason='protocol', transaction=transaction)
    ready = evidence('V02', 'preferences-prepare-backing-observation')
    before = evidence('V02', 'preferences-storage-before')
    command = evidence('V02', 'cleanup-preferences-retire-backing-command')
    python = command['argv'][3]
    refusals = [dict(schema=1, status='refused', problem=problem)]
    if host == 'opensuse':
        refusals.append(dict(schema=1, status='refused',
                             problem='Plain NTFS-3G image remains attached to its original autoclearing loop'))
    if (case['key'] != f'{host}/V02/cryfs/{filesystem}/backing/file-backed-dir/mixed/cli/passphrase/none/default'
            or grant['key'] != case['key'] or recipe['operation'] != operation or recipe['cleanup'] != 'release-owned-storage'
            or case['cleanup'] != 'retained' or case['reason'] != 'assertion' or case['artifact_sha256'] != artifact
            or case['steps'][-1]['id'] != failed or case['steps'][-1]['status'] != 'FAIL'
            or any(s['status'] != 'PASS' for s in case['steps'][:-1])
            or not re.fullmatch(interpreter + r'/python3\.[0-9]+', python)
            or command['argv'][:3] != [target.identity.sudo, '-n', '--']
            or command['status'] != 'completed' or command['exit'] != 1 or command['retained'] is not False
            or ready['transaction'] != transaction or ready['status'] != 'ready' or before['valid'] is not True
            or ready['directory']['path'] != str(root / 'backing/data')
            or ready['backing']['mount']['mountpoint'] != str(root / 'backing')
            or evidence('V02', 'preferences-retire-backing-observation') not in refusals
            or evidence('V02', 'retained-resources') != {'resources': [resource]}
            or evidence('B06', 'package-probe-observation')['candidate_processes'] != []):
        raise ValueError('The retained V02 backing differs from the interrupted retirement.')
    if host == 'opensuse':
        backing = ready['backing']
        loop = backing['loop']
        if (case['steps'][-2]['id'] != 'verify-detached' or evidence('V02', 'native-ntfs')['driver'] != 'ntfs-3g'
                or ready != evidence('V02', 'verify-backing-before-close-observation')
                or loop['boot'] != target.owner['boot'] or loop['autoclear'] is not True
                or loop['image'] != str(root / 'journal/backing.img') or loop['loop'] != backing['mount']['source']
                or backing['mount']['filesystem'] != 'fuseblk' or backing['filesystem']['filesystem'] != 'ntfs'):
            raise ValueError('The original ntfs-3g fixture has no verified CryFS close.')
    else:
        terminal = evidence('V02', 'write-terminal')
        if (ready['payload']['path'] != str(root / 'payload') or ready['backing']['superblock']['filesystem'] != 'ufs2'
                or terminal['argv'] != [target.identity.sudo, '-n', '--', '/usr/local/bin/lurker', 'mount', '--method',
                                        'cryfs', str(root / 'backing/data/vault'), str(root / 'payload/mount')]
                or terminal['status'] != 'completed' or terminal['exit'] != 1 or terminal['retained'] is not False
                or terminal['terminal_eof'] is not True or terminal['protocol_valid'] is not True):
            raise ValueError('The original OpenBSD CryFS mount has no confirmed failed exit.')
    return python, dict(schema=1, action='resume-' + filesystem, transaction=transaction, lock=target.owner,
                        original=ready), before


def detached_directory(packet):
    from lurker_lab.common.mount_paths import mount_root_metadata
    from lurker_lab.suites.resources import retained_grant

    work, record = retained_grant(**packet['grant'])
    grant, original = record['directory'], packet['original']
    linux = packet['action'] == 'resume-ntfs'
    point = (work / 'payload' if linux else Path(original['payload']['path'])) / 'mount'
    if (grant['transaction'] != original['transaction'] or grant['backing'] != original['directory']
            or grant['backend'] != 'cryfs' or grant['mountpoint'] != str(point) or grant.get('mount') is not None
            or grant['filesystem'] != ('ntfs' if linux else 'ufs2') or 'interruption' in grant):
        raise ValueError('The retained CryFS grant changed.')
    if linux:
        from lurker_lab.suites.resources import directory_id
        from lurker_lab.suites.storage.storage_inventory import case_sessions
        from lurker_lab.suites.linux.linux_state import mount_inventory
        from lurker_lab.suites.storage.mounted_identity import mount_unescape
        mounts = mount_inventory(Path('/proc/self/mountinfo').read_text())
        if (any(Path(mount_unescape(row['mountpoint'])).is_relative_to(point.parent) for row in mounts)
                or directory_id(point.parent) != record['trees']['payload'] or point.resolve(strict=True) != point
                or mount_root_metadata(point.lstat()) != grant['underlay'] or any(point.iterdir())
                or case_sessions(Path(grant['backing']['path']) / 'vault', point)):
            raise ValueError('The original CryFS mount or session is unresolved.')
    return grant['underlay']


def verify_retirement_grant(target, request):
    grant, = target.grants
    program = GRANT_TOOLS + getsource(detached_directory) + '\nprint(json.dumps(detached_directory(request)))'
    packet = dict(action=request['action'], original=request['original'], grant=grant,
                  tools=target.request['tools_path'], tools_sha256=target.request['tools_sha256'])
    return run(target, target.request['python'], program, packet)
