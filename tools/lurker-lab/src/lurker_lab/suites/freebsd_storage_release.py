"""Require original MD and process references to be absent before source removal."""

from .freebsd_md_backing import freebsd_md_backing
from .freebsd_md_identity import freebsd_md_units
from .linux_loop_identity import storage_source_record
from .mount_paths import open_mount_directory
from .pkg_guard import guard_owner, root_path


def freebsd_storage_unreferenced(claim, query):
    import os
    from pathlib import Path
    import platform
    import stat
    if os.geteuid() != 0 or platform.system() != 'FreeBSD' or not isinstance(claim, dict):
        raise ValueError('FreeBSD source retirement requires its original administrator claim')
    owner = guard_owner(claim['lock'])
    source = claim['source']
    if (not isinstance(source, dict) or set(source) != {'device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'}
            or any(type(value) is not int or not 0 <= value < 2**64 for value in source.values())
            or not source['inode'] or source['mode'] != stat.S_IFREG | 0o600 or source['links'] != 1
            or source['uid'] != owner['uid'] or source['bytes'] != 536870912):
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
    references = output(['/usr/bin/fstat', '-m', *paths]).splitlines()
    if (not references or references[0].split()[:4] != ['USER', 'CMD', 'PID', 'FD']
            or references[0].split()[-1:] != ['NAME'] or len(references) > 100000):
        raise ValueError('FreeBSD retirement process inventory has an unknown shape')
    for line in references[1:]:
        if not line.strip(): continue
        fields = line.split()
        if len(fields) < 4 or not fields[2].isascii() or not fields[2].isdecimal() or int(fields[2]) <= 0:
            raise ValueError('FreeBSD retirement process reference has an unknown identity')
        raise ValueError('FreeBSD original source or fixture directory still has a process reference')
    if md_references() != before:
        raise ValueError('FreeBSD MD reference inventory changed during source retirement')
    check_source()
    guard_owner(owner)
    return {'kernel_mds': 0, 'process_references': 0, 'observed_md_units': len(before), 'native_fstat_probes': 1}
