"""Match the original installed BSD VeraCrypt session and its native filesystem."""

import re

from lurker_lab.common.records import bounded_regular_file
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_VERACRYPT_MOUNTS, dragonfly_veracrypt_mount_pattern
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.freebsd.freebsd_zfs_identity import FREEBSD_VAULT_ZFS_POOL
from lurker_lab.suites.interfaces.session_output import session_rows
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS


VERACRYPT_AUXILIARY = r'/tmp/\.veracrypt_aux_mnt-[a-f0-9]{32}'
UNTRACKED = b'lurker: Target is untracked.'


def session_query(binary, source):
    return [binary, 'session', 'status', str(source), '--json', '--color=never']


def session_result(source, code, output):
    if code == 1 and output.strip() == UNTRACKED:
        return []
    if code != 0:
        raise ValueError('The CLI could not check the assigned session')
    row, = session_rows(b'[' + output + b']')
    if row['source_path'] != str(source):
        raise ValueError('The CLI selected another source')
    return [row]


def case_sessions(case, label, binary, source, environment, *, cleanup):
    """Ask the CLI about one source. Keep all other sessions out of evidence."""
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation(label, session_query(binary, source), case.work, environment, timeout_seconds=60)
    if result['status'] != 'completed' or case.retained:
        raise ValueError('The assigned session check did not complete')
    rows = session_result(source, result['exit'], bounded_regular_file(result['log'], 1024**2))
    return [(row['source_path'], row.get('mountpoint') or '') for row in rows]


def native_session_listing(output):
    return sorted((row['source_path'], row.get('mountpoint') or '') for row in session_rows(output))


def owned_native_session(before, after, source, target):
    expected = (str(source), str(target))
    return expected not in before and len(after) == len(before) + 1 and expected in after and [
        line for line in after if line != expected] == before


def bsd_veracrypt_mount(system, before, after, target, *, dragonfly_filesystem=None, freebsd_filesystem=None,
                       openbsd_filesystem=None):
    if before.get('valid') is not True or after.get('valid') is not True:
        raise ValueError('Native storage inventory is unavailable')
    if (dragonfly_filesystem not in DRAGONFLY_VERACRYPT_MOUNTS
            or (dragonfly_filesystem is not None and system != 'DragonFly')):
        raise ValueError('Native VeraCrypt requires the assigned DragonFly filesystem')
    if freebsd_filesystem is not None and (system != 'FreeBSD' or freebsd_filesystem not in FREEBSD_MD_FILESYSTEM_MOUNTS):
        raise ValueError('Native VeraCrypt requires the assigned FreeBSD filesystem')
    if openbsd_filesystem is not None and (system != 'OpenBSD' or openbsd_filesystem not in {'ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS}):
        raise ValueError('Native VeraCrypt requires the assigned OpenBSD filesystem')
    dragonfly_type = DRAGONFLY_VERACRYPT_MOUNTS[dragonfly_filesystem]
    dragonfly_provider = dragonfly_veracrypt_mount_pattern(dragonfly_filesystem)
    freebsd_mount = r'/dev/md(?:0|[1-9][0-9]{0,7})' + ('@DATA' if freebsd_filesystem == 'hammer2' else '')
    if freebsd_filesystem == 'zfs':
        freebsd_mount = FREEBSD_VAULT_ZFS_POOL
    openbsd_mount = ('fuse', 'fusefs') if openbsd_filesystem in OPENBSD_EXCHANGE_TOOLS else ('ffs', r'/dev/vnd(?:0|[1-9][0-9]{0,4})a')
    expected = {'FreeBSD': (FREEBSD_MD_FILESYSTEM_MOUNTS.get(freebsd_filesystem, 'ufs'), freebsd_mount),
                'OpenBSD': openbsd_mount,
                'DragonFly': (dragonfly_type, dragonfly_provider)}
    if system not in expected:
        raise ValueError('Native VeraCrypt mount requires an assigned BSD host')
    filesystem, pattern = expected[system]
    def selected(inventory):
        return [row for row in inventory['mounts'] if mount_unescape(row['target']) == target]
    mounted = selected(after)
    if selected(before) or len(mounted) != 1:
        raise ValueError('Native mount inventory does not contain one new test mount')
    row = mounted[0]
    source = mount_unescape(row['source'])
    remaining = [other for other in after['mounts'] if other is not row]
    extras = [other for other in remaining if other not in before['mounts']]
    auxiliary = re.compile(r'/tmp/\.veracrypt_aux_mnt(?:[0-9]+|-[a-f0-9]{32})')
    if (row['type'] != filesystem or re.fullmatch(pattern, source) is None or {'ro', 'read-only'} & set(row['flags'])
            or [other for other in remaining if other not in extras] != before['mounts'] or len(extras) > 1
            or extras and (system == 'DragonFly' or not extras[0]['type'].startswith('fuse')
                           or auxiliary.fullmatch(mount_unescape(extras[0]['target'])) is None)):
        raise ValueError('The new mount does not identify the native VeraCrypt filesystem')
    volume = {'source': source, 'mountpoint': target, 'filesystem': filesystem}
    if openbsd_filesystem:
        if len(extras) != 1 or re.fullmatch(VERACRYPT_AUXILIARY, mount_unescape(extras[0]['target'])) is None:
            raise ValueError('OpenBSD mount requires one new VeraCrypt auxiliary generation')
        volume['auxiliary'] = mount_unescape(extras[0]['target'])
    return volume
