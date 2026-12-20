"""Require original MD and process references to be absent before source removal."""

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .freebsd_md_backing import freebsd_md_backing
from .freebsd_geli_profile import freebsd_geli_image_bytes
from .freebsd_md_identity import freebsd_md_units
from .freebsd_fstat import freebsd_fstat_empty
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.packages.pkg_guard import guard_owner, root_path


def require_released_native_sessions(*targets):
    import os
    from pathlib import Path
    import stat
    registry = Path('/var/run/lurker-run/0/bsd')
    if not os.path.lexists(registry):
        return
    directory = root_path(registry, directory=True)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise ValueError('FreeBSD native session directory is not private')
    records = list(directory.glob('*.json'))
    if len(records) > 4096:
        raise ValueError('FreeBSD native session inventory exceeds its bound')
    for path in records:
        session = load_json(bounded_regular_file(root_path(path, single=True), 1024**2))
        mounted = session.get('mounted') or {}
        for value in (session.get('source'), session.get('create_target'),
                      session.get('intended_mountpoint'), mounted.get('target')):
            if isinstance(value, str) and any(Path(value).is_relative_to(target) for target in targets):
                raise ValueError('A FreeBSD native session still refers to the original fixture')


def freebsd_storage_unreferenced(claim, query, *, image_bytes=None, allow_confirmed_reboot=False):
    import os
    from pathlib import Path
    import platform
    import stat
    if os.geteuid() != 0 or platform.system() != 'FreeBSD' or not isinstance(claim, dict):
        raise ValueError('FreeBSD source retirement requires its original administrator claim')
    boot_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    owner = guard_owner(claim['lock'], **boot_options)
    source = claim['source']
    if image_bytes is None:
        image_bytes = freebsd_geli_image_bytes(claim.get('profile_filesystem'))
    if type(image_bytes) is not int or not 512 <= image_bytes < 2**63 or image_bytes % 512:
        raise ValueError('FreeBSD source retirement has an invalid expected image size')
    if (not isinstance(source, dict) or set(source) != {'device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'}
            or any(type(value) is not int or not 0 <= value < 2**64 for value in source.values())
            or not source['inode'] or source['mode'] != stat.S_IFREG | 0o600 or source['links'] != 1
            or source['uid'] != owner['uid'] or source['bytes'] != image_bytes):
        raise ValueError('FreeBSD source retirement lacks its original private regular file')
    paths = [claim[name] for name in ('image', 'source_parent', 'mountpoint')]
    for path in paths:
        if (not isinstance(path, str) or not Path(path).is_absolute() or str(Path(path)) != path
                or path == '/' or '..' in Path(path).parts or len(os.fsencode(path)) > 4096
                or Path(path).is_relative_to('/dev') or any(ord(char) < 32 for char in path)):
            raise ValueError('FreeBSD retirement paths are not bounded canonical fixture paths')
    if str(Path(claim['image']).parent) != claim['source_parent']:
        raise ValueError('FreeBSD retirement source differs from its original parent')
    for tool in ('/sbin/mdconfig', '/sbin/geom', '/usr/bin/fstat'):
        root_path(Path(tool).resolve(strict=True))
    def output(argv):
        result = query(argv)
        if (type(result.get('exit')) is not int or result['exit'] != 0 or result.get('stderr')
                or not isinstance(result.get('stdout'), bytes) or len(result['stdout']) > 32*1024**2):
            raise ValueError('FreeBSD retirement native reference inventory is unavailable')
        return result['stdout'].decode('utf-8', 'strict')
    def check_source():
        parent = open_mount_directory(claim['source_parent'])
        try:
            current = os.stat(Path(claim['image']).name, dir_fd=parent, follow_symlinks=False)
            if storage_source_record(current) != source:
                raise ValueError('FreeBSD original source changed during reference inventory')
        finally: os.close(parent)
    def md_references():
        units = freebsd_md_units(output(['/sbin/mdconfig', '-l']))
        if len(units) > 4096:
            raise ValueError('FreeBSD retirement MD inventory exceeds its unit bound')
        records = []
        for unit in sorted(units):
            record = freebsd_md_backing(output(['/sbin/geom', 'md', 'list', unit]), unit)
            if (record['source_device'], record['source_inode']) == (source['device'], source['inode']):
                raise ValueError('FreeBSD original encrypted source still has a kernel MD reference')
            records.append(record)
        return records
    check_source()
    before = md_references()
    probes = freebsd_fstat_empty(paths, query)
    if md_references() != before:
        raise ValueError('FreeBSD MD reference inventory changed during source retirement')
    check_source()
    session_release = {}
    if claim.get('profile_credential') == 'keyfile' and 'profile_filesystem' not in claim:
        require_released_native_sessions(claim['source_parent'], claim['mountpoint'])
        session_release = {'native_sessions': 0}
    guard_owner(owner, **boot_options)
    return {'kernel_mds': 0, 'process_references': 0, 'observed_md_units': len(before),
            'native_fstat_probes': probes, **session_release}
