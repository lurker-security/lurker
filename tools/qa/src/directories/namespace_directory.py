"""Owned namespace operations beneath the same held native mount."""

import os
import stat

from lurker_lab.common.records import json_bytes
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.payload_files import PayloadDirectory, PayloadMismatch, payload_file_record, payload_name, sync_directory


def namespace_file_identity(mount, record):
    # These FUSE engines can refresh cached timestamps after a write or rename.
    # Keep the timestamps in the evidence and compare the file identity and content separately.
    if (mount['system'], mount.get('filesystem')) in {
            ('FreeBSD', 'fusefs.cryfs'), ('FreeBSD', 'fusefs.gocryptf'), ('Darwin', 'fuse-t')}:
        return {name: value for name, value in record.items() if name not in {'ctime_ns', 'mtime_ns'}}
    return record


class NamespaceDirectory(PayloadDirectory):
    def __init__(self, parent, name):
        if not isinstance(parent,(MountGuard,NamespaceDirectory)):
            raise ValueError('namespace directory requires its held mount or owned parent')
        self.parent,self.name,self.descriptor=parent,payload_name(name),None
        self.guard=parent if isinstance(parent,MountGuard) else parent.guard
        parent.check(True)
        os.mkdir(name,0o700,dir_fd=parent.descriptor)
        before=os.stat(name,dir_fd=parent.descriptor,follow_symlinks=False)
        if not stat.S_ISDIR(before.st_mode):raise ValueError('created namespace entry is not a directory')
        self.original=mount_root_metadata(before)
        self.descriptor=os.open(name,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=parent.descriptor)
        try:
            self.check(True)
            sync_directory(self.guard, parent.descriptor)
        except BaseException:
            self.close()
            raise

    def check(self, writable=False):
        if self.descriptor is None:raise ValueError('namespace directory descriptor is closed')
        self.parent.check(writable)
        self.guard.check_descriptor(self.descriptor,writable)
        named=mount_root_metadata(os.stat(self.name,dir_fd=self.parent.descriptor,follow_symlinks=False))
        if named!=self.original or mount_root_metadata(os.fstat(self.descriptor))!=self.original:
            raise ValueError('namespace directory no longer owns its original named inode')
        return named

    def absent(self, name):
        payload_name(name);self.check()
        try:os.stat(name,dir_fd=self.descriptor,follow_symlinks=False)
        except FileNotFoundError:return True
        raise ValueError('namespace destination or removed entry is still present')

    def verified_file(self, name, expected, *, after_rename=False):
        data,observed=self.read(name, after_rename=after_rename)
        original = {key: expected[key] for key in observed}
        if json_bytes(observed) != json_bytes(original):
            mount = self.guard.expected
            # UFS soft updates can publish the rename's change time after
            # the affected parent directories have returned from fsync.
            refreshed = (after_rename and mount['system'] == 'FreeBSD' and mount.get('filesystem') == 'ufs'
                         and original['ctime_ns'] < observed['ctime_ns']
                         and json_bytes(original | {'ctime_ns': observed['ctime_ns']}) == json_bytes(observed))
            refreshed = refreshed or namespace_file_identity(mount, observed) == namespace_file_identity(mount, original)
            if not refreshed or self.read(name) != (data, observed):
                raise PayloadMismatch({'expected_file': original, 'observed_file': observed},
                                      'namespace file differs from its original verified bytes or metadata')
        descriptor,before=self._open_regular(name,os.O_RDONLY)
        try:
            if before != {key: value for key, value in observed.items() if key != 'sha256'}:
                raise PayloadMismatch({'read_file': observed, 'opened_file': before},
                                      'namespace file changed before its mutation')
            return descriptor,data,observed
        except BaseException:
            os.close(descriptor)
            raise

    def rename_file(self, name, target, destination, expected, *, after_rename=False):
        if not isinstance(target,NamespaceDirectory) or target.guard is not self.guard:
            raise ValueError('namespace file move requires the same held native mount')
        self.check(True);target.check(True);target.absent(destination)
        descriptor,data,before=self.verified_file(name,expected,after_rename=after_rename)
        try:
            self.guard.check_descriptor(descriptor,True)
            target.absent(destination)
            os.rename(name,destination,src_dir_fd=self.descriptor,dst_dir_fd=target.descriptor)
            os.fsync(self.descriptor)
            if target is not self:os.fsync(target.descriptor)
            self.absent(name)
            operation = 'read-renamed-file'
            try:
                received,after=target.read(destination, after_rename=True)
                operation = 'stat-held-file'
                held = payload_file_record(os.fstat(descriptor))
            except OSError as error:
                observation = {'rename_completed': True, 'old_name_absent': True,
                               'operation': operation, 'native_errno': error.errno}
                stage = getattr(error, 'payload_read_stage', None)
                if operation == 'read-renamed-file' and stage in (
                        'lookup', 'open', 'fstat-opened', 'pread', 'stat-after-read', 'fstat-after-read', 'close'):
                    observation['read_stage'] = stage
                raise PayloadMismatch(observation,
                                      'namespace file verification failed after rename') from error
            # NetBSD and DragonFly derive file inodes from MSDOS directory
            # entries. The held file must still match the new entry.
            changed_by_rename = {'sha256', 'ctime_ns'}
            mount = self.guard.expected
            if mount['system'] in {'NetBSD', 'DragonFly'} and mount.get('filesystem') == 'msdos':
                changed_by_rename.add('inode')
            stable = namespace_file_identity(mount, before).keys() - changed_by_rename
            if (received!=data or any(after[key]!=before[key] for key in stable)
                    or held!={key:value for key,value in after.items() if key!='sha256'}):
                raise PayloadMismatch({'before_rename': before, 'after_rename': after, 'held_file': held,
                                       'bytes_match': received == data},
                                      'namespace rename changed its original file identity or bytes')
            self.guard.check_descriptor(descriptor,True)
            self.check(True);target.check(True)
            return after|{'old_name_absent':True,'source_parent_synced':True,'target_parent_synced':True}
        finally:os.close(descriptor)

    def rename_self(self, destination):
        payload_name(destination);self.check(True)
        if isinstance(self.parent,NamespaceDirectory):self.parent.absent(destination)
        else:raise ValueError('namespace directory rename requires its owned namespace parent')
        old=self.name
        os.rename(old,destination,src_dir_fd=self.parent.descriptor,dst_dir_fd=self.parent.descriptor)
        self.name=destination
        sync_directory(self.guard, self.parent.descriptor)
        self.parent.absent(old)
        self.check(True)
        return {'root':self.original,'old_name_absent':True,'parent_synced':True}

    def remove_file(self, name, expected, *, after_rename=False):
        self.check(True)
        descriptor,data,before=self.verified_file(name,expected,after_rename=after_rename)
        try:
            self.guard.check_descriptor(descriptor,True)
            if payload_file_record(os.stat(name,dir_fd=self.descriptor,follow_symlinks=False))!={key:value for key,value in before.items() if key!='sha256'}:
                raise ValueError('namespace file name changed before removal')
            os.unlink(name,dir_fd=self.descriptor)
            os.fsync(self.descriptor)
            self.absent(name)
            self.check(True)
            return {'original':before,'absent':True,'parent_synced':True}
        finally:os.close(descriptor)

    def remove_self(self):
        self.check(True)
        if self.names():raise ValueError('namespace directory is not empty before removal')
        self.parent.check(True)
        # BSD callers close the held directory before native rmdir. The
        # protected private parent and original named identity stay checked.
        self.close()
        if mount_root_metadata(os.stat(self.name,dir_fd=self.parent.descriptor,follow_symlinks=False))!=self.original:
            raise ValueError('namespace directory changed before removal')
        os.rmdir(self.name,dir_fd=self.parent.descriptor)
        sync_directory(self.guard, self.parent.descriptor)
        self.parent.check(True)
        try:os.stat(self.name,dir_fd=self.parent.descriptor,follow_symlinks=False)
        except FileNotFoundError:return {'root':self.original,'absent':True,'parent_synced':True}
        raise ValueError('namespace directory remains after removal')
