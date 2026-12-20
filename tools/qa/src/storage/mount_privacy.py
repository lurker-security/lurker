"""Fixed unrelated-account read probes for an original live VM memory fixture."""

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.file_crypto.isolation_authority import guard_owner, root_path
from lurker_lab.suites.file_crypto.isolation_root import root_record
from lurker_lab.suites.file_crypto.isolation_startup import startup_process, startup_query
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from .payload_fixture import PAYLOAD_CONTROL_BASE, control_mount_signature, control_process_absent, drop_control_user


def privacy_target_snapshot(point):
    import os
    from pathlib import Path
    import stat
    point=Path(point)
    parents=[]
    for parent in (point.parent,*point.parent.parents):
        entry=root_path(parent,True);info=entry.stat()
        if not info.st_mode & 0o001:raise ValueError('unrelated-account probe parent is not traversable')
        parents.append({'path':str(entry),**mount_root_metadata(info)})
    root=open_mount_directory(str(point))
    try:
        child=os.open('Lurker test payload',os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,dir_fd=root)
        try:
            directory=os.fstat(child)
            file=os.stat('bitcoin.pdf',dir_fd=child,follow_symlinks=False)
            if (directory.st_dev!=os.fstat(root).st_dev or file.st_dev!=directory.st_dev
                    or not stat.S_ISREG(file.st_mode) or file.st_nlink!=1 or file.st_size!=184292):
                raise ValueError('unrelated-account probe lacks its original regular public payload')
            return {'parents':parents,'payload':mount_root_metadata(directory),
                    'bitcoin':mount_root_metadata(file)|{'bytes':file.st_size,'links':file.st_nlink,
                                                        'mtime_ns':file.st_mtime_ns,'ctime_ns':file.st_ctime_ns}}
        finally:os.close(child)
    finally:os.close(root)


def privacy_packet(descriptor):
    import os
    data=bytearray()
    while len(data)<4096:
        byte=os.read(descriptor,1)
        if not byte:raise ValueError('unrelated-account child has an incomplete proof packet')
        if byte==b'\n':return load_json(bytes(data))
        data.extend(byte)
    raise ValueError('unrelated-account proof packet exceeds its bound')


def privacy_child(user, point, gate, proof):
    import json
    import os
    from pathlib import Path
    def publish(value):
        packet=(json.dumps(value,sort_keys=True)+'\n').encode()
        if len(packet)>4096 or os.write(proof,packet)!=len(packet):
            raise ValueError('unrelated-account child could not publish its bounded proof')
    os.setsid()
    beginning=0
    for descriptor in sorted((gate,proof)):
        os.closerange(beginning,descriptor);beginning=descriptor+1
    os.closerange(beginning,int(os.sysconf('SC_OPEN_MAX')))
    drop_control_user(user)
    identity={'schema':1,'pid':os.getpid(),'uid':os.getuid(),'euid':os.geteuid(),
              'gid':os.getgid(),'egid':os.getegid(),'groups':os.getgroups(),'administrator_removed':True}
    publish(identity|{'stage':'ready'})
    if os.read(gate,1)!=b'X':os._exit(125)
    os.close(gate)
    # chdir checks the entire real parent chain with this account's effective
    # IDs and native ACLs. Parent mode bits alone cannot supply that proof.
    os.chdir(str(Path(point).parent))
    observations=[]
    for name,path,directory in (('mount-root',point,True),('payload-directory',point+'/Lurker test payload',True),
                                ('bitcoin-file',point+'/Lurker test payload/bitcoin.pdf',False)):
        try:
            descriptor=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | (os.O_DIRECTORY if directory else 0))
        except OSError as error:observations.append({'target':name,'opened':False,'errno':error.errno})
        else:
            try:
                count=0 if directory else len(os.read(descriptor,1))
                observations.append({'target':name,'opened':True,'bytes_read':count})
            finally:os.close(descriptor)
    publish(identity|{'stage':'observed','parent_traversed':True,'cwd':os.getcwd(),'observations':observations})
    os.close(proof)
    os._exit(0)


def validate_privacy_identity(value, user, pid, stage):
    import json
    if not isinstance(value,dict):raise ValueError('unrelated-account identity is not a proof record')
    expected={'schema':1,'pid':pid,'uid':user.pw_uid,'euid':user.pw_uid,'gid':user.pw_gid,'egid':user.pw_gid,
              'groups':value.get('groups'),'administrator_removed':True,'stage':stage}
    if stage=='observed':expected.update(parent_traversed=True,cwd=value.get('cwd'),observations=value.get('observations'))
    if json.dumps(value,sort_keys=True)!=json.dumps(expected,sort_keys=True) or value['groups'] not in ([],[user.pw_gid]):
        raise ValueError('unrelated-account child retained foreign or administrator credentials')


def validate_privacy_denials(observed, point):
    import errno
    from pathlib import Path
    rows=observed.get('observations')
    if (observed.get('parent_traversed') is not True or observed.get('cwd')!=str(Path(point).parent)
            or not isinstance(rows,list) or len(rows)!=3 or any(not isinstance(row,dict) for row in rows)
            or [row.get('target') for row in rows]!=['mount-root','payload-directory','bitcoin-file']
            or any(set(row)!={'target','opened','errno'} or row['opened'] is not False
                   or type(row['errno']) is not int or row['errno'] not in {errno.EACCES,errno.EPERM} for row in rows)):
        raise ValueError('unrelated-account read was allowed or failed without an actual permission denial')


def run_privacy_probe(journal, claim, query):
    import os
    from pathlib import Path
    import pwd
    user=pwd.getpwnam('nobody')
    if user.pw_uid<=0 or user.pw_gid<=0 or user.pw_uid==claim['lock']['uid']:
        raise ValueError('host has no distinct unprivileged nobody account for the fixed privacy probe')
    point=claim['mountpoint'];mounted=root_record(journal.parent/'mounted.json')
    targets=privacy_target_snapshot(point)
    save_record(journal/'intent.json',{'schema':1,'lock':claim['lock'],'transaction':claim['transaction'],
                'uid':user.pw_uid,'gid':user.pw_gid,'mount':mounted,'targets':targets})
    gate_in,gate_out=os.pipe();proof_in,proof_out=os.pipe();process=None
    try:pid=os.fork()
    except BaseException:
        for descriptor in (gate_in,gate_out,proof_in,proof_out):os.close(descriptor)
        raise
    if pid==0:
        try:privacy_child(user,point,gate_in,proof_out)
        except BaseException:os._exit(125)
    os.close(gate_in);os.close(proof_out)
    try:
        ready=privacy_packet(proof_in);validate_privacy_identity(ready,user,pid,'ready')
        process=startup_process(query,pid);save_record(journal/'child.json',process)
        if control_mount_signature(Path(point))!=mounted or privacy_target_snapshot(point)!=targets:
            raise ValueError('privacy fixture changed before unrelated-account admission')
        guard_owner(claim['lock'])
        save_record(journal/'exec-intent.json',{'schema':1,'process':process,'identity':ready,'mount':mounted,'targets':targets})
        if os.write(gate_out,b'X')!=1:raise ValueError('unrelated-account read admission was incomplete')
        os.close(gate_out);gate_out=None
        observed=privacy_packet(proof_in);validate_privacy_identity(observed,user,pid,'observed')
    finally:
        if gate_out is not None:os.close(gate_out)
        os.close(proof_in)
        waited,status=os.waitpid(pid,0)
        save_record(journal/'child-terminal.json',{'schema':1,'pid':pid,'process':process,'waited_pid':waited,
                                                  'exit':os.waitstatus_to_exitcode(status)})
    if waited!=pid or os.waitstatus_to_exitcode(status)!=0 or not control_process_absent(query,process):
        raise ValueError('unrelated-account child lacks its original successful terminal proof')
    validate_privacy_denials(observed,point)
    if control_mount_signature(Path(point))!=mounted or privacy_target_snapshot(point)!=targets:
        raise ValueError('privacy fixture changed during unrelated-account inspection')
    guard_owner(claim['lock'])
    result={'schema':1,'status':'PASS','scope':'native-memory-fixture-privacy-control','product_qualification':False,
            'transaction':claim['transaction'],'process':process,'identity':observed,'targets':targets,
            'worker_exited_zero':True,'original_child_absent':True,'mount_unchanged':True}
    save_record(journal/'result.json',result)
    return result


def privacy_operation(request):
    import fcntl
    import os
    from pathlib import Path
    import platform
    import re
    if (not isinstance(request,dict) or set(request)!={'schema','transaction','lock'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['transaction'],str) or re.fullmatch('[a-f0-9]{32}',request['transaction']) is None
            or platform.system() not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}):
        raise ValueError('invalid fixed VM memory-fixture privacy request')
    owner=guard_owner(request['lock'])
    base=Path(PAYLOAD_CONTROL_BASE)/request['transaction'];root_path(base,True)
    journal=base/'journal';root_path(journal,True)
    claim=root_record(journal/'claim.json');mounted=root_record(journal/'mounted.json')
    if (claim['transaction']!=request['transaction'] or claim['lock']!=owner or claim['mountpoint']!=str(base/'mount')
            or control_mount_signature(base/'mount')!=mounted or (journal/'retired.json').exists()):
        raise ValueError('privacy request changed the original live memory-fixture lease')
    descriptor=os.open(journal/'privacy.guard',os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(descriptor,fcntl.LOCK_EX | fcntl.LOCK_NB)
        query=startup_query(journal)
        process=root_record(journal/'child.json')
        if (control_process_absent(query,claim['controller']) or control_process_absent(query,process)
                or (journal/'child-terminal.json').exists()
                or root_record(journal/'exec-intent.json')!={'schema':1,'child':process,'worker':claim['worker'],'mount':mounted}):
            raise ValueError('privacy probe requires its original live admitted payload worker')
        privacy=journal/'privacy'
        if privacy.exists():return root_record(privacy/'result.json')
        privacy.mkdir(mode=0o700)
        try:return run_privacy_probe(privacy,claim,startup_query(privacy))
        except BaseException:
            save_record(privacy/'retained.json',{'schema':1,'transaction':claim['transaction'],'lock':owner})
            raise
    finally:os.close(descriptor)
