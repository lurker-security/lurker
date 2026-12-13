"""Read the complete pinned public payload without following links or special files."""

import os
from pathlib import Path
import stat

from lurker_lab.common.mount_paths import open_mount_directory
from .payload_spec import payload_expectations, verified_payloads


def load_payload_inputs(directory):
    if os.geteuid()==0:
        raise ValueError('public payload inputs must be read as the login user')
    path=Path(directory)
    if not path.is_absolute() or str(path)!=str(directory) or path!=path.resolve(strict=True):
        raise ValueError('public payload input directory must be canonical')
    descriptor=open_mount_directory(str(path))
    try:
        expected=payload_expectations('write')
        if set(os.listdir(descriptor))!=set(expected):
            raise ValueError('public payload input inventory differs from its fixed names')
        result={}
        for name,record in expected.items():
            held=os.open(name,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=descriptor)
            try:
                before=os.fstat(held)
                if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size!=record['bytes']:
                    raise ValueError('public payload input has an invalid regular-file identity')
                data=bytearray()
                while len(data)<=record['bytes']:
                    block=os.read(held,min(1024*1024,record['bytes']+1-len(data)))
                    if not block:break
                    data.extend(block)
                def identity(info):
                    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
                            info.st_size,info.st_mtime_ns,info.st_ctime_ns)
                if identity(before)!=identity(os.fstat(held)) or identity(before)!=identity(os.stat(name,dir_fd=descriptor,follow_symlinks=False)):
                    raise ValueError('public payload input changed during its bounded read')
                result[name]=bytes(data)
            finally:os.close(held)
        return verified_payloads(result,'write')
    finally:os.close(descriptor)
