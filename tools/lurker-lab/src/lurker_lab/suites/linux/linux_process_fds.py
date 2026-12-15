"""Bounded native descriptor metadata; never open or read a process's target files."""

from .linux_process_identity import linux_process_stat
from .linux_loop_identity import storage_source_record


def linux_fdinfo(raw,inode):
    if type(raw) is not bytes or len(raw)>16384:raise ValueError('native descriptor metadata exceeds its bound')
    values={}
    for line in raw.splitlines():
        key,separator,value=line.partition(b':')
        if key in {b'flags',b'mnt_id',b'ino'}:
            if not separator or key in values:raise ValueError('native descriptor metadata repeats an identity field')
            value=value.strip()
            if (not value or len(value)>24 or not value.isdigit()
                    or (key==b'flags' and any(character not in b'01234567' for character in value))):
                raise ValueError('native descriptor metadata has malformed numeric fields')
            values[key]=int(value,8 if key==b'flags' else 10)
    if set(values)!={b'flags',b'mnt_id',b'ino'} or values[b'ino']!=inode or values[b'mnt_id']<=0:
        raise ValueError('native descriptor metadata does not match its held inode and mount')
    return {'flags':values[b'flags'],'mount_id':values[b'mnt_id']}


def linux_process_descriptors(pid):
    import os
    import stat
    before=linux_process_stat(pid)
    directory=os.open('/proc/'+str(pid)+'/fd',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        names=[]
        with os.scandir(directory) as entries:
            for entry in entries:
                if not entry.name.isascii() or not entry.name.isdecimal() or len(entry.name)>10:
                    raise ValueError('native descriptor inventory has an invalid descriptor number')
                names.append(entry.name)
                if len(names)>4096:raise ValueError('native descriptor inventory exceeds its count bound')
        records=[]
        for name in sorted(names,key=int):
            try:
                info=os.stat(name,dir_fd=directory,follow_symlinks=True)
                descriptor=os.open('/proc/'+str(pid)+'/fdinfo/'+name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:raw=os.read(descriptor,16385)
                finally:os.close(descriptor)
                metadata=linux_fdinfo(raw,info.st_ino)
                current=os.stat(name,dir_fd=directory,follow_symlinks=True)
            except FileNotFoundError:continue  # A vanished unrelated FD supplies no positive ownership evidence.
            if storage_source_record(info)!=storage_source_record(current) or info.st_rdev!=current.st_rdev:
                raise ValueError('native descriptor changed while its metadata was observed')
            kind=('regular' if stat.S_ISREG(info.st_mode) else 'block' if stat.S_ISBLK(info.st_mode)
                  else 'socket' if stat.S_ISSOCK(info.st_mode) else 'other')
            records.append({'fd':int(name),'kind':kind,'rdevice':info.st_rdev,**storage_source_record(info),**metadata})
        if linux_process_stat(pid)['start_ticks']!=before['start_ticks']:
            raise ValueError('native descriptor owner changed its original process birth')
        return records
    finally:os.close(directory)
