"""Read-only installed CLI lease admission through protected OS-Python source."""

import inspect

from .linux_guard import guard_owner,root_path
from .linux_lease_identity import lease_primitives_source,linux_lease_source_peer
from .linux_lease_watch import linux_pidfd_witness
from .linux_loop_identity import observe_linux_loop
from .linux_process_identity import linux_process_identity
from lurker_lab.common.mount_paths import open_mount_directory


def trusted_process_executable(pid,path,expected_sha256):
    import hashlib
    import os
    import re
    import stat
    if (os.geteuid()!=0 or type(pid) is not int or pid<=0 or not isinstance(expected_sha256,str)
            or re.fullmatch('[a-f0-9]{64}',expected_sha256) is None):
        raise ValueError('trusted process executable requires its administrator PID and fixed digest')
    executable=root_path(path);descriptor=os.open(executable,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_mode&0o111!=0o111 or before.st_size<=0 or before.st_size>512*1024*1024):
            raise ValueError('trusted process executable has invalid bounded geometry or permissions')
        process=linux_process_identity(pid)
        if os.readlink('/proc/'+str(pid)+'/exe')!=str(executable):raise ValueError('native process executes a different installed path')
        record=lambda info:(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
        if record(os.stat('/proc/'+str(pid)+'/exe'))!=record(before):
            raise ValueError('native process executes a different original installed inode')
        digest=hashlib.sha256();size=0
        while size<=before.st_size:
            block=os.read(descriptor,min(1024*1024,before.st_size+1-size))
            if not block:break
            size+=len(block);digest.update(block)
        stable=lambda value:{key:item for key,item in value.items() if key!='state'}
        if (size!=before.st_size or digest.hexdigest()!=expected_sha256 or record(os.fstat(descriptor))!=record(before)
                or record(os.lstat(executable))!=record(before) or record(os.stat('/proc/'+str(pid)+'/exe'))!=record(before)
                or os.readlink('/proc/'+str(pid)+'/exe')!=str(executable)
                or stable(linux_process_identity(pid))!=stable(process)):
            raise ValueError('native installed executable bytes or original process changed')
        return {'path':str(executable),'sha256':expected_sha256,'device':before.st_dev,'inode':before.st_ino,
                'bytes':before.st_size,'mode':before.st_mode,'uid':before.st_uid,'gid':before.st_gid}
    finally:os.close(descriptor)


def linux_helper_lease_role(pid,uid):
    import os
    from pathlib import Path
    import re
    import stat
    descriptor=os.open('/proc/'+str(pid)+'/cmdline',os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:raw=os.read(descriptor,16385)
    finally:os.close(descriptor)
    if len(raw)>16384:raise ValueError('native trusted helper command exceeds its bound')
    fields=raw.split(b'\0')
    if (len(fields)!=4 or fields[-1]!=b'' or fields[0]!=b'/usr/lib/lurker/bin/lurker-helper'
            or fields[1]!=b'loop-lease'):return None
    try:endpoint=fields[2].decode('ascii','strict')
    except UnicodeError:return None
    # The test environment has no XDG_RUNTIME_DIR. Match the installed runtime selection.
    base = Path('/run/lurker-run')
    fallback = not os.path.lexists(base)
    root = Path('/tmp/lurker') / str(uid) / 'lurker-run' if fallback else base / str(uid)
    if re.fullmatch(str(root) + r'/loop-[a-f0-9]{32}/control\.sock', endpoint) is None:
        return None
    if fallback:
        shared = root.parent.parent.lstat()
        if not stat.S_ISDIR(shared.st_mode) or not shared.st_mode & stat.S_ISVTX or shared.st_uid not in (0, uid):
            raise ValueError('The temporary Lurker directory changed.')
        for directory in (root.parent, root):
            private = directory.lstat()
            if private.st_uid != uid or private.st_mode != 0o40700:
                raise ValueError('The temporary loop directory is not private.')
    parent=open_mount_directory(str(Path(endpoint).parent))
    try:
        info=os.fstat(parent);node=os.stat('control.sock',dir_fd=parent,follow_symlinks=False)
        if info.st_uid!=uid or info.st_mode!=0o40700 or node.st_uid!=uid or not stat.S_ISSOCK(node.st_mode) or node.st_nlink!=1:
            raise ValueError('native lease endpoint lost its original private caller identity')
        return {'path':endpoint,'parent_device':info.st_dev,'parent_inode':info.st_ino,
                'socket_device':node.st_dev,'socket_inode':node.st_ino,'uid':uid}
    finally:os.close(parent)


def observe_cli_loop_lease(request, *, allow_confirmed_reboot=False):
    import os
    from pathlib import Path
    import re
    if (not isinstance(request,dict) or set(request)!={'schema','lock','image','expected_image','loop','client','cli_sha256','helper_sha256','watcher'}
            or type(request['schema']) is not int or request['schema']!=1
            or any(not isinstance(request[name],str) or re.fullmatch('[a-f0-9]{64}',request[name]) is None
                   for name in ('cli_sha256','helper_sha256'))):
        raise ValueError('native CLI lease admission differs from its fixed request')
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot);client=request['client']
    if not isinstance(client,dict) or client.get('uids')!=[owner['uid']]*4 or client.get('boot')!=owner['boot']:
        raise ValueError('native CLI lease has a different original login-user process')
    cli=trusted_process_executable(client['pid'],'/usr/lib/lurker/bin/lurker',request['cli_sha256'])
    observation={name:request[name] for name in ('schema','lock','image','expected_image','loop')}
    loop=observe_linux_loop(observation, allow_confirmed_reboot=allow_confirmed_reboot);matches=[]
    processes=[entry for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdecimal()]
    if len(processes)>100000:raise ValueError('native helper inventory exceeds its process bound')
    for entry in processes:
        try:
            if os.readlink(entry/'exe')!='/usr/lib/lurker/bin/lurker-helper':continue
            endpoint=linux_helper_lease_role(int(entry.name),owner['uid'])
            if endpoint is None:continue
            helper=linux_process_identity(int(entry.name))
            executable=trusted_process_executable(helper['pid'],'/usr/lib/lurker/bin/lurker-helper',request['helper_sha256'])
            try:proof=linux_lease_source_peer(client,helper,request['expected_image'],loop)
            except ValueError:continue  # A different helper cannot supply this source and peer proof.
            if linux_helper_lease_role(helper['pid'],owner['uid'])!=endpoint:
                raise ValueError('original helper changed its lease control endpoint')
            if trusted_process_executable(helper['pid'],executable['path'],executable['sha256'])!=executable:
                raise ValueError('original helper executable changed during lease admission')
            matches.append(proof|{'client_executable':cli,'helper_executable':executable,'endpoint':endpoint})
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matches)!=1:raise ValueError('native CLI has no unique installed helper source lease')
    proof=matches[0];watcher=request['watcher'];witness=None
    if watcher is not None:
        if (not isinstance(watcher,dict) or set(watcher)!={'process','fd'} or not isinstance(watcher['process'],dict)
                or watcher['process'].get('uids')!=[owner['uid']]*4
                or client.get('ppid')!=watcher['process'].get('pid')):
            raise ValueError('native lease watcher is not the original CLI guardian')
        witness=linux_pidfd_witness(watcher['process'],watcher['fd'],proof['helper'])
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
    if (observe_linux_loop(observation, allow_confirmed_reboot=allow_confirmed_reboot)!=loop
            or trusted_process_executable(client['pid'],cli['path'],cli['sha256'])!=cli):
        raise ValueError('original CLI or loop changed after helper admission')
    return loop|{'lease':proof|{'watcher':witness}}


def administrator_cli_lease_source(*, allow_confirmed_reboot=False):
    source=lease_primitives_source(allow_confirmed_reboot=allow_confirmed_reboot)+'\n'+'\n'.join(inspect.getsource(function) for function in
                    (linux_pidfd_witness,trusted_process_executable,linux_helper_lease_role,observe_cli_loop_lease))
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('native CLI lease request exceeds its bound')
 print(json.dumps(observe_cli_loop_lease(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native CLI lease admission refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native CLI lease source exceeds its bound')
    return source
