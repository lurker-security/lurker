"""Hold and revalidate a live native mount before every mounted payload action."""

import os
from pathlib import Path
import platform
import re
import stat

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_state import mount_inventory
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory


def mounted_mode_matches(mount, observed, expected):
    if mount.get('system') == 'NetBSD' and mount.get('filesystem') == 'msdos':
        # NetBSD MSDOSFS reports S_ARCH1 in st_mode, outside the access and file-type bits.
        return (observed & ~0o200000) == (expected & ~0o200000)
    return observed == expected


def mount_unescape(value):
    if re.search(r'\\(?!040|011|012|134)',value):
        raise ValueError('native mount path contains an unknown escape')
    return re.sub(r'\\(040|011|012|134)',lambda match:chr(int(match[1],8)),value)


def linux_mount_identity(path, descriptor, proc='/proc'):
    proc = Path(proc)
    rows = mount_inventory((proc/'self/mountinfo').read_text())
    selected = [row for row in rows if mount_unescape(row['mountpoint']) == path]
    if len(selected) != 1:
        raise ValueError('payload path is not one exact live native mount')
    row = selected[0]
    info = os.fstat(descriptor)
    fdinfo = (proc/'self/fdinfo'/str(descriptor)).read_text().splitlines()
    ids = [line.split(':',1)[1].strip() for line in fdinfo if line.startswith('mnt_id:')]
    inodes = [line.split(':',1)[1].strip() for line in fdinfo if line.startswith('ino:')]
    stat_device = str(os.major(info.st_dev))+':'+str(os.minor(info.st_dev))
    # APFS reports an anonymous device for each volume while mountinfo reports
    # the backing block device. Keep both and bind them with the descriptor's
    # mount ID and inode, as for the Btrfs subvolume device.
    apfs_volume_device = (row['filesystem'] == 'apfs' and os.major(info.st_dev) == 0
                          and os.minor(info.st_dev) > 0 and int(row['device'].split(':', 1)[0]) > 0)
    if (row['id'] <= 0 or ids != [str(row['id'])] or inodes != [str(info.st_ino)]
            or (row['filesystem'] != 'btrfs' and row['device'] != stat_device and not apfs_volume_device)
            or any(len(set(row[key]) & {'ro','rw'}) != 1 for key in ('options','super_options'))):
        raise ValueError('held descriptor does not match a complete native mount identity')
    namespace = (proc/'self/ns/mnt').readlink().as_posix()
    if re.fullmatch(r'mnt:\[[1-9][0-9]*\]',namespace) is None:
        raise ValueError('payload mount namespace is malformed')
    current = open_mount_directory(path)
    try:
        if mount_root_metadata(os.fstat(current)) != mount_root_metadata(info):
            raise ValueError('payload mount path differs from its held descriptor')
    finally:os.close(current)
    return {'schema':1,'system':'Linux','namespace':namespace,'mount_id':str(row['id']),
            'fsid_authority':'mountinfo-fdinfo','mountpoint':path,'source':mount_unescape(row['source']),
            'filesystem':row['filesystem'],'readonly':any('ro' in row[key] for key in ('options','super_options')),
            'mount_root':mount_unescape(row['root']),'filesystem_device':row['device'],'root':mount_root_metadata(info)}


def mounted_identity(path, descriptor, probe=None):
    if platform.system() == 'Linux':
        return linux_mount_identity(path,descriptor)
    if probe is None:
        raise ValueError('the native BSD or Apple descriptor observer is unavailable')
    return probe.identity(path,descriptor)


class MountGuard:
    def __init__(self, path, expected, uid, probe=None):
        if (os.geteuid() == 0 or type(uid) is not int or uid <= 0 or uid != os.getuid() or uid != os.geteuid()
                or path == '/' or not isinstance(expected,dict) or expected.get('mountpoint') != path
                or expected.get('system') != platform.system()):
            raise ValueError('mounted payload requires its assigned login user and disposable native mount')
        self._expected_bytes = json_bytes(expected)
        self.path,self.expected,self.uid,self.probe = path,load_json(self._expected_bytes),uid,probe
        self.descriptor = open_mount_directory(path)
        try:
            if not stat.S_ISDIR(os.fstat(self.descriptor).st_mode):
                raise ValueError('mounted payload root is not a directory')
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self, writable=False):
        if self.descriptor is None or os.getuid() != self.uid or os.geteuid() != self.uid:
            raise ValueError('mounted payload caller or held descriptor changed')
        current = mounted_identity(self.path,self.descriptor,self.probe)
        if json_bytes(current) != self._expected_bytes or type(current.get('readonly')) is not bool or (writable and current['readonly']):
            raise ValueError('mounted payload identity changed or write access is unavailable')
        return current

    def check_descriptor(self, descriptor, writable=False):
        current = self.check(writable)
        info = os.fstat(descriptor)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) or info.st_dev != current['root']['device']:
            raise ValueError('payload descriptor is not a regular member of the held filesystem')
        if platform.system() == 'Linux':
            lines = Path('/proc/self/fdinfo',str(descriptor)).read_text().splitlines()
            ids = [line.split(':',1)[1].strip() for line in lines if line.startswith('mnt_id:')]
            inodes = [line.split(':',1)[1].strip() for line in lines if line.startswith('ino:')]
            if ids != [current['mount_id']] or inodes != [str(info.st_ino)]:
                raise ValueError('payload descriptor belongs to a different kernel mount')
        else:
            self.probe.same_mount(descriptor,current)
        if mount_root_metadata(os.fstat(descriptor)) != mount_root_metadata(info):
            raise ValueError('payload descriptor changed during native mount observation')
        self.check(writable)
        return mount_root_metadata(info)

    def close(self):
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()
