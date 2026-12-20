"""FreeBSD GELI acceptance facts for the installed storage lifecycle."""

import os
import re
from uuid import UUID

from .freebsd_fuse_filesystem import FREEBSD_FUSE_FILESYSTEMS, freebsd_fuse_sector_matches, freebsd_md_mount_source
from .freebsd_plain_ufs2 import FREEBSD_FUSE_BACKINGS
from .freebsd_storage_identity import FREEBSD_GELI_FILESYSTEMS
from .freebsd_zfs_identity import validate_freebsd_vault_pool
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.common.recipes.pkg_inputs import administrator_file


def freebsd_backend_matches(profile, *, credential='passphrase'):
    if credential not in ('passphrase', 'keyfile'):
        return False
    expected = {'format': 'geli', 'version': 7, 'flags': 512, 'autoresize': True, 'cipher': 'aes-xts', 'key_bits': 256,
                'sector_bytes': 4096, 'provider_bytes': 536870912, 'metadata_sector_bytes': 512,
                'kdf': 'keyfile' if credential == 'keyfile' else 'pbkdf2',
                'iterations': -1 if credential == 'keyfile' else 600000,
                'keyslots': 1, 'metadata_checksum_valid': True, 'checksum_algorithm': 'md5',
                'invocation_policy_proven': False}
    return (isinstance(profile, dict) and set(profile) == set(expected)
            and all(type(profile[name]) is type(value) and profile[name] == value for name, value in expected.items()))


def freebsd_fuse_mount_matches(chain, version):
    try:
        filesystem, mount, geli = chain[version], chain['mount'], chain['geli']
        digits = 8 if version == 'exfat' else 16
        return (mount['filesystem'] == 'fusefs' and mount['source'] == geli['path'] and mount['readonly'] is False
                and filesystem['filesystem'] == version and geli['sector_bytes'] == 4096
                and freebsd_fuse_sector_matches(version, filesystem['sector_bytes'], geli['sector_bytes'])
                and 0 < filesystem['filesystem_bytes'] <= geli['bytes']
                and (version != 'ntfs' or geli['bytes'] - filesystem['filesystem_bytes'] in {0, 4096})
                and re.fullmatch(rf'[a-f0-9]{{{digits}}}', filesystem['filesystem_id']) is not None
                and int(filesystem['filesystem_id'], 16) != 0)
    except (KeyError, TypeError, ValueError):
        return False


def freebsd_ext4_mount_matches(chain):
    try:
        facts, mount, geli = chain['ext4'], chain['mount'], chain['geli']
        uuid = UUID(facts['filesystem_id'])
        return (facts['filesystem'] == 'ext4' and uuid.int != 0 and str(uuid) == facts['filesystem_id']
                and facts['block_bytes'] in {1024, 2048, 4096} and type(facts['has_journal']) is bool
                and type(facts['filesystem_bytes']) is int and facts['filesystem_bytes'] > 0
                and 0 <= geli['bytes'] - facts['filesystem_bytes'] < facts['block_bytes']
                and mount['filesystem'] == 'ext2fs' and mount['source'] == geli['path'] and mount['readonly'] is False
                and chain['geli_node']['rdevice'] == mount['root']['device'])
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def freebsd_hammer2_mount_matches(chain):
    try:
        facts, mount, geli = chain['hammer2'], chain['mount'], chain['geli']
        return (facts['filesystem'] == 'hammer2' and facts['provider_bytes'] == geli['bytes']
                and mount['filesystem'] == 'hammer2' and mount['readonly'] is False
                and mount['source'] == freebsd_md_mount_source(geli['path'], 'hammer2')
                and all(re.fullmatch(HAMMER2_UUID, facts[key]) and int(facts[key].replace('-', ''), 16)
                        for key in ('filesystem_id', 'cluster_uuid')))
    except (KeyError, TypeError, ValueError):
        return False


def freebsd_chain_matches(chain, claim, identity):
    try:
        version = claim.get('filesystem', 'ufs2')
        if set(FREEBSD_GELI_FILESYSTEMS) & chain.keys() != {version}:
            return False
        md, geli, filesystem, mounted = (chain[name] for name in ('md', 'geli', version, 'mount'))
        if version in FREEBSD_FUSE_FILESYSTEMS:
            inner_matches = freebsd_fuse_mount_matches(chain, version)
        elif version == 'ext4':
            inner_matches = freebsd_ext4_mount_matches(chain)
        elif version == 'hammer2':
            inner_matches = freebsd_hammer2_mount_matches(chain)
        elif version == 'zfs':
            inner_matches = freebsd_zfs_mount_matches(chain)
        else:
            inner_matches = (filesystem['bytes'] == geli['bytes'] and filesystem['filesystem'] == version
                             and filesystem['mount_id'] == mounted['mount_id'] and mounted['filesystem'] == 'ufs'
                             and chain['geli_node']['rdevice'] == mounted['root']['device'])
        return (chain['system'] == 'FreeBSD' and chain['boot'] == identity.boot and chain['image'] == claim['image']
                and chain['source'] == claim['source'] and chain['profile'] == claim['profile']
                and freebsd_backend_matches(chain['profile'], credential=claim.get('profile_credential', 'passphrase'))
                and md['source_device'] == claim['source']['device'] and md['source_inode'] == claim['source']['inode']
                and md['bytes'] == 536870912 and md['sector_bytes'] == 512 and md['readonly'] is False
                and md['identity_authority'] == 'geom-md-vnode-ident' and md['path'] == '/dev/' + md['unit']
                and geli['consumer'] == md['unit'] and geli['provider'] == md['unit'] + '.eli'
                and geli['path'] == '/dev/' + geli['provider'] and geli['readonly'] is False
                and geli['bytes'] == 536866816 and geli['sector_bytes'] == 4096 and inner_matches
                and (version == 'zfs' or mounted['source'] == freebsd_md_mount_source(geli['path'], version))
                and mounted['readonly'] is False
                and mounted['mountpoint'] == claim['mountpoint'] and mounted['fsid_authority'] == 'descriptor')
    except (KeyError, TypeError, AttributeError): return False


def freebsd_zfs_mount_matches(chain):
    try:
        facts, mount, geli = chain['zfs'], chain['mount'], chain['geli']
        validate_freebsd_vault_pool(facts['pool'])
        return (facts['filesystem'] == mount['filesystem'] == 'zfs'
                and facts['pool'] == mount['source'] and facts['vdev'] == geli['path'] and mount['readonly'] is False
                and type(facts['filesystem_bytes']) is int and 0 < facts['filesystem_bytes'] <= geli['bytes']
                and all(re.fullmatch(r'[1-9][0-9]{0,19}', facts[key]) and int(facts[key]) < 2**64
                        for key in ('filesystem_id', 'pool_guid')))
    except (KeyError, TypeError, ValueError):
        return False


def require_freebsd_zfs_tools(case):
    tools = {}
    try:
        for name in ('zpool', 'zfs'):
            path, digest = administrator_file('/sbin/' + name)
            if not os.access(path, os.X_OK):
                raise ValueError(f'FreeBSD {name} is not executable')
            tools[name] = {'path': path, 'sha256': digest}
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-freebsd-zfs-tools'})
    case.add_evidence('native-freebsd-zfs-tools', tools)


def require_freebsd_ext4_tools(case):
    try:
        path, digest = administrator_file('/usr/local/sbin/mkfs.ext4')
        if not os.access(path, os.X_OK):
            raise ValueError('FreeBSD ext4 formatter is not executable')
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-freebsd-ext4-formatter'})
    case.add_evidence('native-freebsd-ext4-formatter', {'path': path, 'sha256': digest})


def require_freebsd_hammer2_tools(case):
    tools = {}
    try:
        for name in ('newfs_hammer2', 'mount_hammer2', 'hammer2'):
            path, digest = administrator_file('/usr/local/sbin/' + name)
            if not os.access(path, os.X_OK):
                raise ValueError(f'FreeBSD {name} is not executable')
            tools[name] = {'path': path, 'sha256': digest}
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-freebsd-hammer2-tools'})
    case.add_evidence('native-freebsd-hammer2-tools', tools)


def require_freebsd_filesystem_tools(case, filesystem):
    if filesystem == 'ext4':
        require_freebsd_ext4_tools(case)
    elif filesystem == 'hammer2':
        require_freebsd_hammer2_tools(case)
    elif filesystem == 'zfs':
        require_freebsd_zfs_tools(case)
    elif filesystem in FREEBSD_FUSE_FILESYSTEMS:
        formatter, mounter = FREEBSD_FUSE_BACKINGS[filesystem]
        formatter = '/usr/local/sbin/mkexfatfs' if filesystem == 'exfat' else formatter[0]
        try:
            for tool in (formatter, mounter):
                administrator_file(tool)
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-freebsd-' + filesystem + '-tools'})


def freebsd_storage_smoke(case, inputs, identity, state, archive, owner):
    from lurker_lab.suites.storage.storage_smoke import installed_storage_smoke
    if identity.system != 'FreeBSD':
        raise ValueError('FreeBSD installed storage requires its assigned native host')
    require_freebsd_filesystem_tools(case, case.recipe['parameters'].get('filesystem_option'))
    return installed_storage_smoke(case, inputs, identity, state, archive, owner)
