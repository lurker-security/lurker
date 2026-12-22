"""V01 for the default native encrypted file on each BSD."""

import errno
import os

from lurker_lab.suites.cases import matches_recipe
from .bsd_storage_access import observe_unrelated_bsd_access
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_FUSE_FILESYSTEMS, FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.storage.mounted_identity import mounted_mode_matches
from lurker_lab.suites.storage.mounted_namespace import protected_payload_snapshot
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_commands import netbsd_cgd_hammer2_size
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


BSD_FILE_ASSERTIONS = ('bsd-owner-access', 'bsd-unrelated-access-denied', 'bsd-filesystem-features-recorded')
BSD_FILE_HOSTS = frozenset(('freebsd', 'netbsd', 'openbsd', 'dragonflybsd'))


def bsd_file_reboot_recipe(recipe, operation):
    """Keep the write and readback checks, replacing the append close with a normal reboot."""
    recipe.update(id='V10', key=recipe['key'].replace('/V01/', '/V10/'), operation=operation)
    checks = []
    for step in recipe['assertions']:
        name = step['id']
        if name.startswith('namespace-') or name in (*BSD_FILE_ASSERTIONS, 'append-close-exit', 'append-released',
                                                    'append-resources-released'):
            continue
        if name == 'append-volume-before-close':
            checks.extend(assertion(label) for label in ('append-volume-before-reboot', 'normal-reboot-confirmed',
                          'reboot-installed-artifact-match', 'original-reboot-resources-released'))
        else:
            checks.append(step)
    recipe['assertions'] = checks
    return recipe


def bsd_file_lifecycle_recipe(host, backend=None, *, filesystem=None):
    if host not in BSD_FILE_HOSTS:
        raise ValueError('V01 requires one of the default BSD encrypted files')
    eligible = {'freebsd': {'ufs1', *FREEBSD_MD_FILESYSTEM_MOUNTS}, 'openbsd': {'ufs1', *OPENBSD_EXCHANGE_TOOLS},
                'netbsd': {'ufs1', *CGD_DISKLABEL_MOUNTS}, 'dragonflybsd': {'hammer2', *DRAGONFLY_ENCRYPTED_FUSE}}
    if filesystem is not None and filesystem not in eligible.get(host, ()):
        raise ValueError('BSD V01 requires its assigned native filesystem')
    recipe = storage_smoke_recipe(host, 'S03')
    parameters = recipe['parameters']
    if backend is not None and parameters['profile']['backend'] != backend:
        raise ValueError('V01 requires the assigned BSD file backend')
    key = recipe['key'].replace('/S03/', '/V01/').replace('/container/', '/inner/')
    if filesystem is not None:
        key = key.replace('/' + parameters['profile']['filesystem'] + '/', '/' + filesystem + '/')
        parameters.update(filesystem_option=filesystem, create_selection='explicit-native-cli')
        parameters['profile']['filesystem'] = filesystem
        if host == 'netbsd' and filesystem in CGD_DISKLABEL_MOUNTS:
            parameters['profile']['native_filesystem'] = CGD_DISKLABEL_MOUNTS[filesystem]
            if filesystem == 'hammer2':
                parameters['profile'].update(netbsd_cgd_hammer2_size())
        elif host == 'freebsd' and filesystem in FREEBSD_MD_FILESYSTEM_MOUNTS:
            parameters['profile']['native_filesystem'] = FREEBSD_MD_FILESYSTEM_MOUNTS[filesystem]
        elif (host == 'dragonflybsd' and filesystem in DRAGONFLY_ENCRYPTED_FUSE
              or host == 'openbsd' and filesystem in OPENBSD_EXCHANGE_TOOLS):
            parameters['profile']['native_filesystem'] = 'fuse'
        elif filesystem == 'hammer2':
            parameters['profile']['native_filesystem'] = 'hammer2'
    case_key(key)
    recipe.update(id='V01', key=key, suite='storage')
    checks = recipe['assertions']
    if host == 'netbsd' and filesystem == 'ntfs':
        checks.insert(1, assertion('ntfs-prerequisites-ready'))
    offset = next(i + 1 for i, check in enumerate(checks) if check['id'] == 'payload-verify-source-chain-stable')
    checks[offset:offset] = [assertion(name) for name in BSD_FILE_ASSERTIONS]
    return recipe


def observe_pathconf_feature(directory, selectors):
    observed = {}
    for selector in selectors:
        if selector not in os.pathconf_names:
            continue
        try:
            observed[selector] = {'value': os.fpathconf(directory, selector)}
        except OSError as error:
            observed[selector] = {'errno': error.errno}
    values = [entry.get('value') for entry in observed.values()]
    if any(value is not None and value > 0 for value in values):
        status = 'supported'
    elif observed and all(entry.get('value') == 0 or entry.get('errno') in {errno.ENOSYS, errno.EOPNOTSUPP}
                          for entry in observed.values()):
        status = 'unsupported'
    else:
        status = 'unknown'
    return {'status': status, 'selectors': list(selectors), 'pathconf': observed}


def observe_bsd_file_lifecycle(case, fixture, input_directory):
    identity, chain = fixture.identity, fixture.state['current_chain']
    expected = bsd_file_lifecycle_recipe(identity.host_id, filesystem=case.recipe['parameters']['filesystem_option'])
    if (not matches_recipe(case, expected) or fixture.case is not case or fixture.uncertain
            or fixture.state['status'] != 'open' or fixture.state['next_phase'] != 2 or case.retained):
        raise ValueError('BSD filesystem observations require the original final reopen')
    payloads = load_payload_inputs(str(input_directory))
    with fixture.mount_guard() as guard:
        mount = guard.check(writable=True)
        snapshot = protected_payload_snapshot(guard, payloads, 'verify')
        root = mount['root']
        owner = os.getuid() == os.geteuid() == identity.uid == root['uid'] and os.getgid() == root['gid']
        private_directory = (all(snapshot['root'][name] == root[name] for name in ('uid', 'gid'))
                             and mounted_mode_matches(mount, snapshot['root']['mode'], root['mode']))
        files = snapshot['files'].values()
        kind = case.recipe['parameters']['filesystem_option']
        file_modes = (0o100600,)
        if identity.host_id == 'netbsd' and kind in {'ntfs', 'fat32'}:
            file_modes = (0o100700,)
        elif ((identity.host_id == 'freebsd' and kind in FREEBSD_FUSE_FILESYSTEMS)
              or (identity.host_id == 'netbsd' and kind == 'exfat')
              or (identity.host_id == 'openbsd' and kind in OPENBSD_EXCHANGE_TOOLS)
              or (identity.host_id == 'dragonflybsd' and kind in {'exfat', 'ntfs'})):
            file_modes = (0o100600, 0o100700)
        private_files = all(item['uid'] == root['uid'] and item['gid'] == root['gid']
                            and any(mounted_mode_matches(mount, item['mode'], mode) for mode in file_modes) for item in files)
        case.add_evidence('bsd-owner-payload', snapshot)
        case.check('bsd-owner-access', owner and mounted_mode_matches(mount, root['mode'], 0o40700) and private_directory
                   and private_files and snapshot['all_bytes_match'])
        case.check('bsd-unrelated-access-denied', observe_unrelated_bsd_access(case, fixture, guard),
                   failure_reason='timeout' if case.retained else 'assertion')
        wapbl = chain.get('wapbl') is True
        journal = {'status': 'supported' if wapbl else 'unknown', 'wapbl': wapbl,
                   'mount_flags': mount.get('flags'), 'filesystem': mount['filesystem']}
        features = {'journal': journal,
                    'copy-on-write': observe_pathconf_feature(guard.descriptor, ('PC_CLONE', 'PC_REFLINK')),
                    'acl': observe_pathconf_feature(guard.descriptor, ('PC_ACL_EXTENDED', 'PC_ACL_NFS4'))}
        case.add_evidence('bsd-filesystem-features', features)
        case.check('bsd-filesystem-features-recorded', guard.check(writable=True) == mount)
