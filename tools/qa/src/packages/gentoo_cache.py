"""Keep native Portage downloads and build work inside a service-owned lease."""

from pathlib import Path
import stat

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import root_directory, root_path, save_record
from lurker_lab.suites.schema import fields


def portage_account():
    import pwd
    account = pwd.getpwnam('portage')
    if account.pw_uid <= 0 or account.pw_gid <= 0 or account.pw_shell not in {'/bin/false', '/usr/bin/false', '/sbin/nologin', '/usr/sbin/nologin'}:
        raise ValueError('Portage work requires its native non-login service account')
    return account.pw_uid, account.pw_gid


def check_distdir(root, reference):
    root_path(root, True)
    root_path(reference, True)
    if (root.parent != Path('/srv/build/lurker/protected/lab/gentoo-transactions') or root.name != reference.name
            or reference.parent != Path('/srv/build/lurker/protected/gentoo-candidates')):
        raise ValueError('Portage work lease differs from its fixed candidate transaction')
    value = load_json(root_path(root/'distdir.json').read_bytes())
    fields(value, 'path uid gid device inode')
    uid, gid = portage_account()
    parent = root_path('/srv/build/lurker/protected/gentoo-distfiles', True)
    path = parent/root.name
    info = path.lstat()
    if (value['path'] != str(path) or value['uid'] != uid or value['gid'] != gid or (value['device'], value['inode']) != (info.st_dev, info.st_ino)
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != 0o700
            or path.resolve(strict=True) != path):
        raise ValueError('Portage work lease lost its private service ownership or directory identity')
    for name in ('distfiles', 'tmp'):
        child = path/name
        entry = child.lstat()
        if (not stat.S_ISDIR(entry.st_mode) or child.resolve(strict=True) != child or entry.st_uid != uid or entry.st_gid != gid
                or entry.st_mode & 0o002):
            raise ValueError('Portage work child is not confined by its private service parent')
    return path


def create_distdir(root, reference):
    import os
    root_path(root, True)
    root_path(reference, True)
    uid, gid = portage_account()
    claim = load_json(root_path(root/'claim.json').read_bytes())
    if claim['lock']['uid'] == uid:
        raise ValueError('the SSH login user cannot be the native Portage service account')
    if (root.parent != Path('/srv/build/lurker/protected/lab/gentoo-transactions') or root.name != reference.name
            or reference.parent != Path('/srv/build/lurker/protected/gentoo-candidates')):
        raise ValueError('Portage work lease is outside its fixed transaction namespace')
    parent = root_directory('/srv/build/lurker/protected/gentoo-distfiles', 0o755)
    path = parent/root.name
    path.mkdir(mode=0o700)
    os.chown(path, uid, gid)
    path.chmod(0o700)
    for name in ('distfiles', 'tmp'):
        child = path/name
        child.mkdir(mode=0o750)
        os.chown(child, uid, gid)
        child.chmod(0o750)
    info = path.lstat()
    save_record(root/'distdir.json', {'path': str(path), 'uid': uid, 'gid': gid, 'device': info.st_dev, 'inode': info.st_ino})
    for directory in (path, parent):
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return check_distdir(root, reference)
