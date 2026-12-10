"""FreeBSD GELI and UFS acceptance facts for the installed storage lifecycle."""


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


def freebsd_chain_matches(chain, claim, identity):
    try:
        version = claim.get('filesystem', 'ufs2')
        if {'ufs1', 'ufs2'} & chain.keys() != {version}:
            return False
        md, geli, filesystem, mounted = (chain[name] for name in ('md', 'geli', version, 'mount'))
        return (chain['system'] == 'FreeBSD' and chain['boot'] == identity.boot and chain['image'] == claim['image']
                and chain['source'] == claim['source'] and chain['profile'] == claim['profile']
                and freebsd_backend_matches(chain['profile'], credential=claim.get('profile_credential', 'passphrase'))
                and md['source_device'] == claim['source']['device'] and md['source_inode'] == claim['source']['inode']
                and md['bytes'] == 536870912 and md['sector_bytes'] == 512 and md['readonly'] is False
                and md['identity_authority'] == 'geom-md-vnode-ident' and md['path'] == '/dev/' + md['unit']
                and geli['consumer'] == md['unit'] and geli['provider'] == md['unit'] + '.eli'
                and geli['path'] == '/dev/' + geli['provider'] and geli['readonly'] is False
                and geli['bytes'] == filesystem['bytes'] == 536866816 and geli['sector_bytes'] == 4096
                and filesystem['filesystem'] == version and filesystem['mount_id'] == mounted['mount_id']
                and mounted['source'] == geli['path'] and mounted['filesystem'] == 'ufs' and mounted['readonly'] is False
                and mounted['mountpoint'] == claim['mountpoint'] and mounted['fsid_authority'] == 'descriptor'
                and chain['geli_node']['rdevice'] == mounted['root']['device'])
    except (KeyError, TypeError, AttributeError): return False


def freebsd_storage_smoke(case, inputs, identity, state, archive, owner):
    from .storage_smoke import installed_storage_smoke
    if identity.system != 'FreeBSD':
        raise ValueError('FreeBSD installed storage requires its assigned native host')
    return installed_storage_smoke(case, inputs, identity, state, archive, owner)
