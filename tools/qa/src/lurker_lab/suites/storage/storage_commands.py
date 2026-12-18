"""Frozen S03/S04 default-container commands; private helper bodies stay in memory."""

from pathlib import PurePosixPath

from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.interfaces.helper_recipe import helper_system
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_HAMMER2_FILE_MIB


STORAGE_COMMANDS=('create','open-write','close-write','open-append','close-append','open-verify','close-verify')
LINUX_STORAGE_FILESYSTEMS = ("ext4", "xfs", "ufs1", "ufs2", "ntfs", "exfat", "hammer2", "zfs", "apfs")
TCRYPT_BLOCK_FILESYSTEMS = ("ext4", "xfs", "exfat", "ntfs", "hammer2", "zfs", "apfs")
TCRYPT_STORAGE_FILESYSTEMS = (*TCRYPT_BLOCK_FILESYSTEMS, "ufs1", "ufs2")


def default_storage_profile(host):
    system=helper_system(host)
    backend,filesystem,native=(('luks','btrfs','btrfs') if host in LINUX else {
        'freebsd':('geli','ufs2','ufs'),'netbsd':('cgd','ufs2','ffs'),
        'openbsd':('softraid','ufs2','ffs'),'dragonflybsd':('luks1','ufs1','ufs'),
        'macos':('apple','apfs','apfs')}[host])
    return {'system':system,'backend':backend,'filesystem':filesystem,'native_filesystem':native,
            'size_gb':'0.5','size_mib':512,'logical_image_bytes':536870912,
            'source_bytes':None if host=='macos' else 536870912,
            'source_size_policy':'native-udif-geometry' if host=='macos' else 'exact-file-bytes',
            'credential':'passphrase','cipher':'aes',
            'source_kind':'file',
            'cli_prompt_policy':'linux-cryptsetup-v1' if host in LINUX else 'lurker-passphrase-v1'}


def netbsd_cgd_hammer2_size():
    extent = CGD_HAMMER2_FILE_MIB * 1024**2
    return {'size_gb': str(CGD_HAMMER2_FILE_MIB / 1024), 'size_mib': CGD_HAMMER2_FILE_MIB,
            'logical_image_bytes': extent, 'source_bytes': extent}


def storage_paths(image, mountpoint):
    for value in (image,mountpoint):
        if (not isinstance(value,str) or not value.startswith('/') or value.startswith('//') or str(PurePosixPath(value))!=value
                or '..' in PurePosixPath(value).parts or len(value.encode('utf-8'))>4096
                or any(ord(char)<32 for char in value) or value=='/' or PurePosixPath(value).is_relative_to('/dev')):
            raise ValueError('storage smoke requires bounded canonical regular-file fixture paths')
    if image==mountpoint or PurePosixPath(image).is_relative_to(mountpoint) or PurePosixPath(mountpoint).is_relative_to(image):
        raise ValueError('encrypted source and mountpoint must be independent paths')
    return image,mountpoint


def linux_create_cipher(profile):
    if profile is None:
        return 'luks', 'aes'
    if (not isinstance(profile, dict) or set(profile) != {'backend', 'cipher'}
            or profile['backend'] not in ('luks', 'luks1') or profile['cipher'] not in ('aes', 'serpent', 'twofish')):
        raise ValueError('unknown explicit Linux LUKS create profile')
    return profile['backend'], profile['cipher']


def linux_veracrypt_create_cipher(profile):
    if (not isinstance(profile, dict) or set(profile) != {'backend', 'cipher'}
            or profile['backend'] != 'veracrypt' or profile['cipher'] not in ('aes', 'serpent', 'twofish')):
        raise ValueError('unknown explicit Linux VeraCrypt create profile')
    return profile['backend'], profile['cipher']


def linux_explicit_create_profile(profile, filesystem):
    backend, cipher = linux_create_cipher(profile)
    if filesystem is not None and (filesystem not in LINUX_STORAGE_FILESYSTEMS or (backend, cipher) != ('luks1', 'aes')):
        raise ValueError('the explicit Linux LUKS profile has no admitted filesystem combination')
    return backend, cipher


def method_options(backend):
    """Translate native profile identifiers to public CLI options."""
    if backend == 'auto':
        return []
    return ['--method', 'luks2' if backend == 'luks' else backend]


def cli_size(gib):
    return '--size=512MiB' if gib == '0.5' else f'--size={gib}GiB'


def storage_cli_command(host, binary, action, image, mountpoint, *, filesystem=None, create_profile=None,
                        open_backend=None, replace_existing=False, login_user=False):
    profile=default_storage_profile(host);storage_paths(image,mountpoint)
    if (not isinstance(binary,str) or not binary.startswith('/') or binary.startswith('//')
            or str(PurePosixPath(binary))!=binary or '..' in PurePosixPath(binary).parts
            or any(ord(char)<32 for char in binary) or action not in STORAGE_COMMANDS):
        raise ValueError('unknown installed storage command or executable')
    filesystems = LINUX_STORAGE_FILESYSTEMS if host in LINUX else {
        "freebsd": ("ufs1", *FREEBSD_MD_FILESYSTEM_MOUNTS), "netbsd": ("fat32", "ntfs", "ufs1", "hammer2", "ext4", "exfat", "zfs"),
        "openbsd": ("ufs1", "ntfs", "exfat"), "dragonflybsd": ("hammer2", *DRAGONFLY_ENCRYPTED_FUSE),
    }.get(host, ())
    if filesystem is not None and filesystem not in filesystems:
        raise ValueError("unknown installed storage filesystem")
    if type(login_user) is not bool or (login_user and not (
            host in LINUX and action == 'create' and isinstance(create_profile, dict)
            and create_profile.get('backend') == 'veracrypt')):
        raise ValueError('The login-user metadata control requires Linux VeraCrypt creation')
    if type(replace_existing) is not bool:
        raise ValueError('invalid existing-file replacement setting')
    if replace_existing:
        if host not in LINUX or action != 'create' or any(value is not None for value in (filesystem, create_profile, open_backend)):
            raise ValueError('existing-file replacement requires the default Linux file create')
        return [binary, 'create', '--force', image, cli_size(profile['size_gb'])]
    if open_backend is not None:
        if (host not in LINUX or (action != 'open-write' and not (action.startswith('open-') and open_backend == 'veracrypt')) or open_backend not in ('luks1', 'veracrypt')
                or filesystem is not None or create_profile is not None):
            raise ValueError('explicit encrypted open requires an assigned Linux file mount')
        # This observer requires the kernel loop and TCRYPT prompt, even
        # when an installed login-user provider would win default selection.
        mode = ['--mode', 'privileged'] if open_backend == 'veracrypt' else []
        return [binary, 'mount', *mode, *method_options(open_backend), image, mountpoint]
    if create_profile is not None:
        if host == 'dragonflybsd' and action == 'create' and filesystem is None:
            backend, cipher = linux_create_cipher(create_profile)
            if backend != 'luks1':
                raise ValueError('DragonFly explicit create requires its LUKS1 profile')
            return [binary, 'create', *method_options(backend), '--cipher', cipher, image, cli_size(profile['size_gb'])]
        if host not in LINUX or action != 'create':
            raise ValueError('explicit Linux crypto profile requires its create action')
        if isinstance(create_profile, dict) and create_profile.get('backend') == 'veracrypt':
            if filesystem is not None and filesystem not in TCRYPT_STORAGE_FILESYSTEMS:
                raise ValueError('the explicit VeraCrypt profile has no admitted filesystem combination')
            backend, cipher = linux_veracrypt_create_cipher(create_profile)
        else:
            backend, cipher = linux_explicit_create_profile(create_profile, filesystem)
        options = ['--filesystem', filesystem] if filesystem is not None else []
        mode = ['--mode', 'unprivileged' if login_user else 'privileged'] if backend == 'veracrypt' else []
        return [binary, 'create', *mode, *method_options(backend), '--cipher', cipher, *options, image, cli_size(profile['size_gb'])]
    if action=='create':
        options = [*method_options(profile["backend"]), "--filesystem", filesystem] if filesystem is not None else []
        size = netbsd_cgd_hammer2_size()['size_gb'] if host == 'netbsd' and filesystem == 'hammer2' else profile['size_gb']
        return [binary,'create',*options,image,cli_size(size)]
    if action.startswith('open-'):
        backend=profile['backend'] if action=='open-write' or host=='netbsd' else 'auto'
        return [binary,'mount',*method_options(backend),image,mountpoint]
    return [binary,'unmount',mountpoint]


def storage_helper_request(host, action, image, mountpoint, passphrase=None):
    profile=default_storage_profile(host);storage_paths(image,mountpoint)
    if action not in STORAGE_COMMANDS:raise ValueError('unknown default-container helper action')
    if action.startswith('close-'):
        if passphrase is not None:raise ValueError('normal helper close must not carry a credential')
        return {'action':'unmount','privilege_mode':'privileged','target':mountpoint,'tag':None,'volume_type':'auto'}
    if (type(passphrase) is not bytes or not 16<=len(passphrase)<=64
            or any(char<32 or char>126 for char in passphrase)):
        raise ValueError('storage smoke requires a private printable passphrase')
    common={'privilege_mode':'privileged','peer_sources':[],'passphrase':passphrase.decode('ascii'),'keyfile':None}
    if action=='create':
        return common|{'action':'create','target':image,'size_gb':profile['size_gb'],'force':False,
                       'source_kind':'file','volume_type':profile['backend'],'cipher':'aes','filesystem':None}
    return common|{'action':'mount','source':image,'mountpoint':mountpoint,'tag':None,'allow_degraded':False,
                   'volume_type':profile['backend'] if action=='open-write' else 'auto'}
