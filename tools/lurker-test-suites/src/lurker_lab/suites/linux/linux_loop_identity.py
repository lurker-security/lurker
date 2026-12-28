"""Read a loop's kernel backing identity without changing devices or publishing native buffers."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .linux_guard import confirmed_linux_handoff, guard_owner, root_path
from lurker_lab.common.mount_paths import open_mount_directory


def storage_source_record(info):
    return {'device':info.st_dev,'inode':info.st_ino,'mode':info.st_mode,'uid':info.st_uid,
            'gid':info.st_gid,'links':info.st_nlink,'bytes':info.st_size}


def decode_loop_status(packet):
    import struct
    if type(packet) not in {bytes,bytearray} or len(packet)!=232:
        raise ValueError('native loop status has an unknown ABI')
    values=struct.unpack('=QQQQQIIII64s64s32sQQ',packet)
    device,inode,rdevice,offset,limit,number,encryption,key_bytes,flags=values[:9]
    # LOOP_GET_STATUS64 includes legacy loop-encryption fields. Never publish
    # its name buffers, reserved words or key bytes, including on refusal.
    if (not device or not inode or rdevice or encryption or key_bytes or any(values[11])
            or flags & ~(1|4|16)):
        raise ValueError('native loop is not a plain bounded file attachment')
    return {'device':device,'inode':inode,'offset':offset,'size_limit':limit,'number':number,
            'readonly':bool(flags&1),'autoclear':bool(flags&4),'direct_io':bool(flags&16)}


def observe_linux_loop(request, *, live_payload=False, helper_stage=False, allow_unbound=False):
    import errno
    import fcntl
    import os
    from pathlib import Path
    import platform
    import re
    import stat
    import struct

    if (os.geteuid()!=0 or platform.system()!='Linux' or struct.calcsize('P')!=8 or type(live_payload) is not bool or not isinstance(request,dict)
            or type(allow_unbound) is not bool or set(request)!={'schema','lock','image','expected_image','loop'}
            or type(request['schema']) is not int or request['schema']!=1):
        raise ValueError('native loop observation requires its fixed administrator request')
    owner=guard_owner(request['lock'])
    boot=owner['boot']
    expected=request['expected_image']
    if (not isinstance(expected,dict) or set(expected)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in expected.values())
            or expected['uid']!=(0 if helper_stage else owner['uid']) or expected['mode']!=stat.S_IFREG|0o600
            or expected['links']!=1 or expected['bytes']!=536870912 or not expected['device'] or not expected['inode']):
        raise ValueError('native loop observation requires its private smoke image identity')
    image=request['image']
    if (not isinstance(image,str) or not image.startswith('/') or image.startswith('//') or image=='/'
            or str(Path(image))!=image or '..' in Path(image).parts or len(os.fsencode(image))>4096
            or any(ord(character)<32 for character in image) or Path(image).is_relative_to('/dev')):
        raise ValueError('native loop image path is not a canonical regular-file source')
    loop=request['loop']
    if not isinstance(loop,str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',loop) is None:
        raise ValueError('native loop path is not a bounded whole loop device')
    parent=open_mount_directory(str(Path(image).parent))
    source=descriptor=None
    try:
        source=os.open(Path(image).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        before=os.fstat(source)
        if storage_source_record(before)!=expected:
            raise ValueError('native loop source differs from the assigned image')
        # /dev itself must be a native directory, never a user-selected alias.
        dev=open_mount_directory('/dev')
        try:descriptor=os.open(Path(loop).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dev)
        except FileNotFoundError:
            if allow_unbound:
                # A missing /dev node alone cannot prove that a dynamic loop went away.
                try:os.lstat(Path('/sys/class/block')/Path(loop).name)
                except FileNotFoundError:return None
            raise
        finally:os.close(dev)
        block=os.fstat(descriptor)
        if (not stat.S_ISBLK(block.st_mode) or os.major(block.st_rdev)!=7
                or os.minor(block.st_rdev)!=int(loop[9:])):
            raise ValueError('native loop node has a different kernel device identity')

        def inspect_loop():
            packet=bytearray(232)
            try:fcntl.ioctl(descriptor,0x4c05,packet,True)  # LOOP_GET_STATUS64, read only.
            except OSError as error:
                if allow_unbound and error.errno in {errno.ENXIO,errno.ENODEV}:return None
                raise
            status=decode_loop_status(packet)
            size=bytearray(8);readonly=bytearray(4)
            fcntl.ioctl(descriptor,0x80081272,size,True)  # BLKGETSIZE64.
            fcntl.ioctl(descriptor,0x125e,readonly,True)  # BLKROGET.
            size=struct.unpack('=Q',size)[0];readonly=struct.unpack('=I',readonly)[0]
            if (status['device']!=before.st_dev or status['inode']!=before.st_ino
                    or status['offset'] or status['size_limit'] or status['number']!=os.minor(block.st_rdev)
                    or size!=before.st_size or readonly not in {0,1} or bool(readonly)!=status['readonly']):
                raise ValueError('native loop backing identity, extent or access differs from the assigned image')
            return status|{'bytes':size,'block_device':block.st_rdev}

        observed=inspect_loop()
        guard_owner(request['lock'])
        current=os.stat(Path(image).name,dir_fd=parent,follow_symlinks=False)
        node=os.lstat(loop)
        # A mounted filesystem can update its backing file timestamps. Only
        # the mounted-chain observer selects this policy, after native mount
        # admission. Prompt-time observations keep timestamp stability.
        stable=lambda info:(storage_source_record(info),None if live_payload else (info.st_mtime_ns,info.st_ctime_ns))
        if (stable(before)!=stable(os.fstat(source)) or stable(before)!=stable(current)
                or (node.st_dev,node.st_ino,node.st_mode,node.st_rdev)!=(block.st_dev,block.st_ino,block.st_mode,block.st_rdev)
                or observed!=inspect_loop()):
            raise ValueError('native loop or source changed during observation')
        # Reopen all path components to reject a renamed or replaced parent.
        current_parent=open_mount_directory(str(Path(image).parent))
        try:
            if stable(os.stat(Path(image).name,dir_fd=current_parent,follow_symlinks=False))!=stable(before):
                raise ValueError('native loop source path changed during observation')
        finally:os.close(current_parent)
        if observed is None:return None
        return {'schema':1,'system':'Linux','boot':boot,'image':image,'source':expected,
                'loop':loop,**observed}
    finally:
        if descriptor is not None:os.close(descriptor)
        if source is not None:os.close(source)
        os.close(parent)


def administrator_loop_source():
    functions=[unique_object,reject_constant,load_json,root_path,confirmed_linux_handoff,guard_owner,open_mount_directory,
               storage_source_record,decode_loop_status,observe_linux_loop]
    source=('import json,sys\n'
            +'\n'.join(inspect.getsource(function) for function in functions))
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('loop observation request exceeds its bound')
 print(json.dumps(observe_linux_loop(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native loop observation refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native loop observer source exceeds its bound')
    return source
