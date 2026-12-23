"""Fixed VM-only memory filesystem control supervised by protected OS Python."""

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.file_crypto.isolation_root import root_record
from lurker_lab.suites.file_crypto.isolation_startup import startup_query, startup_process
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.file_crypto.isolation_authority import guard_owner, root_directory, root_path
from lurker_lab.suites.file_crypto.isolation_references import root_references
from .payload_mfs import control_mfs_provider, control_mfs_terminal


PAYLOAD_CONTROL_BASE = '/srv/build/lurker/protected/lab/payload-controls'


def control_mount_signature(path):
    import os
    descriptor=open_mount_directory(str(path))
    try:
        result=mount_root_metadata(os.fstat(descriptor))
        result['statvfs_id']=os.fstatvfs(descriptor).f_fsid
        return result
    finally:os.close(descriptor)


def control_user_file(value, uid, executable=False):
    import hashlib
    import os
    from pathlib import Path
    import stat
    path=Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('payload control input path is not canonical')
    parent=open_mount_directory(str(path.parent))
    try:descriptor=os.open(path.name,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=parent)
    finally:os.close(parent)
    try:
        info=os.fstat(descriptor)
        allowed={0,uid} if executable else {uid}
        # A login-user SDK may use a shared primary group. It is never a
        # privileged executable: only the permanently dropped child runs it.
        forbidden=0o7002 if executable and info.st_uid==uid else 0o7022
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in allowed or info.st_mode & forbidden
                or info.st_nlink!=1 or not 0<info.st_size<=64*1024*1024 or (executable and not info.st_mode & 0o111)):
            raise ValueError('payload control input has an unsafe regular-file identity')
        with os.fdopen(descriptor,'rb',closefd=False) as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
        def identity(info):
            return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
                    info.st_size,info.st_mtime_ns,info.st_ctime_ns)
        if identity(info)!=identity(os.fstat(descriptor)) or identity(info)!=identity(path.lstat()):
            raise ValueError('payload control input changed during observation')
        return {'path':str(path),'sha256':digest,'device':info.st_dev,'inode':info.st_ino,'bytes':info.st_size}
    finally:os.close(descriptor)


def control_worker_inputs(selected, uid):
    if not isinstance(selected,dict) or set(selected)!={'python','tools','tools_sha256','manifest','manifest_sha256'}:
        raise ValueError('payload control worker has unknown executable inputs')
    worker={name:control_user_file(selected[name],uid,name=='python') for name in ('python','tools','manifest')}
    if worker['tools']['sha256']!=selected['tools_sha256'] or worker['manifest']['sha256']!=selected['manifest_sha256']:
        raise ValueError('payload control worker sources differ from the frozen request')
    return worker


def control_commands(system, mountpoint, uid, gid):
    from pathlib import Path
    def tool(name):
        original=Path(name)
        root_path(original.parent,True)
        selected=root_path(original.resolve(strict=True))
        if not selected.stat().st_mode & 0o111:raise ValueError('native fixture tool is not executable')
        return str(original)
    if system=='Linux':
        mount=[tool('/usr/bin/mount'),'-t','tmpfs','-o','size=33554432,nr_inodes=128,mode=0700,uid='+str(uid)+',gid='+str(gid),'tmpfs',str(mountpoint)]
        unmount=[tool('/usr/bin/umount'),str(mountpoint)]
    elif system=='FreeBSD':
        mount=[tool('/sbin/mount'),'-t','tmpfs','-o','size=33554432,inodes=128,mode=0700,uid='+str(uid)+',gid='+str(gid),'tmpfs',str(mountpoint)]
        unmount=[tool('/sbin/umount'),str(mountpoint)]
    elif system=='OpenBSD':
        mount=[tool('/sbin/mount_mfs'),'-s','65536','-i','262144','-o','noasync,nodev,nosuid,noexec','swap',str(mountpoint)]
        unmount=[tool('/sbin/umount'),str(mountpoint)]
    elif system in {'NetBSD','DragonFly'}:
        mount=[tool('/sbin/mount_tmpfs'),'-s','33554432','-n','128','-u',str(uid),'-g',str(gid),'-m','0700','tmpfs',str(mountpoint)]
        unmount=[tool('/sbin/umount'),str(mountpoint)]
    else:raise ValueError('memory fixture control is assigned only to disposable VMs')
    return mount,unmount


def control_process_absent(query, process):
    result=query(['/bin/ps','-p',str(process['pid']),'-o','lstart='])
    if result=={'exit':1,'stdout':'','stderr':''}:return True
    if result['exit']!=0 or result['stderr'] or not result['stdout'].strip():
        raise ValueError('payload control process identity is uncertain')
    return result['stdout'].strip()!=process['signature']


def drop_control_user(user, *, observe_groups=None):
    import os
    os.setgroups([])
    # A privileged native setuid/setgid sets the real, effective and saved
    # IDs. NetBSD does not expose the setresuid/getresuid Python interfaces.
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    groups = os.getgroups() if observe_groups is None else observe_groups()
    if ((os.getuid(),os.geteuid(),os.getgid(),os.getegid())!=(user.pw_uid,user.pw_uid,user.pw_gid,user.pw_gid)
            or set(groups)-{user.pw_gid}):
        raise ValueError('payload control worker retained administrator credentials')
    for name,expected in (('getresuid',user.pw_uid),('getresgid',user.pw_gid)):
        function=getattr(os,name,None)
        if function is not None and function()!=(expected,)*3:
            raise ValueError('payload control worker retained a saved administrator identity')
    try:os.setuid(0)
    except PermissionError:pass
    else:raise ValueError('payload control worker can regain administrator identity')


def retire_payload_control(journal, claim, query, current=False):
    import os
    from pathlib import Path
    guard_owner(claim['lock'])
    if not current and not control_process_absent(query,claim['controller']):
        raise ValueError('original payload control supervisor is still live')
    mountpoint=Path(claim['mountpoint'])
    child=journal/'child.json'
    if child.exists():
        process=root_record(child)
        terminal=root_record(journal/'child-terminal.json')
        intent=root_record(journal/'exec-intent.json')
        if (any(terminal.get(name)!=value or type(terminal.get(name)) is not type(value) for name,value in process.items())
                or type(terminal.get('waited_pid')) is not int or terminal['waited_pid']!=process['pid']
                or type(terminal.get('exit')) is not int
                or intent!={'schema':1,'child':process,'worker':claim['worker'],'mount':root_record(journal/'mounted.json')}
                or not control_process_absent(query,process)):
            raise ValueError('payload control worker lacks its original terminal identity')
        if (journal/'worker-result.json').exists():
            output=root_record(journal/'worker-result.json')
            if (type(output.get('schema')) is not int or output['schema']!=1
                    or output.get('pid')!=process['pid'] or type(output.get('pid')) is not int
                    or output.get('native_children_terminal') is not True):
                raise ValueError('payload control worker has unresolved native inspection children')
        else:
            import platform
            if terminal['exit']!=125 or list(mountpoint.iterdir()) or any((journal/name).stat().st_size for name in ('worker.stdout','worker.stderr')):
                raise ValueError('payload control has no worker completion or empty terminal fixture proof')
            references=root_references(mountpoint,[str(mountpoint)],query,platform.system())
            save_record(journal/'empty-terminal-references.json',references)
            if references['processes']:
                raise ValueError('empty terminal payload fixture still has native users')
    mounted=journal/'mounted.json'
    if mounted.exists():
        if control_mount_signature(mountpoint)!=root_record(mounted):
            raise ValueError('payload control mounted root changed from its original lease')
        if claim.get('fixture')=='mfs' and control_mfs_provider(claim,query)!=root_record(journal/'provider.json'):
            raise ValueError('memory FFS provider changed its original native lease')
        result=query(claim['unmount'])
        if result['exit']!=0 or result['stderr']:
            raise ValueError('owned payload fixture did not close normally')
    else:
        result=root_record(journal/'mount-result.json')
        if result['exit']==0:
            raise ValueError('payload fixture mount completed without an admitted root identity')
    if control_mount_signature(mountpoint)!=claim['underlying'] or list(mountpoint.iterdir()):
        raise ValueError('payload control underlying directory changed or is not empty')
    if (journal/'provider.json').exists():
        save_record(journal/'provider-terminal.json',control_mfs_terminal(root_record(journal/'provider.json'),query,control_process_absent))
    mountpoint.rmdir()
    value={'schema':1,'state':'retired','transaction':claim['transaction'],'lock':claim['lock'],'root_absent':True}
    save_record(journal/'retired.json',value)
    save_record(journal/'state.json',value)
    return value


def run_payload_control(journal, claim, worker, query):
    import json
    import os
    from pathlib import Path
    import pwd
    result=query(claim['mount'])
    save_record(journal/'mount-result.json',result)
    if result['exit']!=0 or result['stderr']:
        return retire_payload_control(journal,claim,query,current=True)|{'control_pass':False,'reason':'native-mount-failed'}
    mounted=control_mount_signature(Path(claim['mountpoint']))
    user=pwd.getpwuid(claim['lock']['uid'])
    if mounted['device']==claim['underlying']['device'] or mounted['uid']!=user.pw_uid or mounted['gid']!=user.pw_gid or mounted['mode'] & 0o777!=0o700:
        raise ValueError('new payload fixture does not have its isolated native user root')
    save_record(journal/'mounted.json',mounted)
    if claim.get('fixture')=='mfs':save_record(journal/'provider.json',control_mfs_provider(claim,query))
    save_record(journal/'state.json',{'schema':1,'state':'mounted','transaction':claim['transaction'],'mount':mounted})
    incoming,outgoing=os.pipe()
    with (journal/'worker.stdout').open('xb') as stdout,(journal/'worker.stderr').open('xb') as stderr:
        pid=os.fork()
        if pid==0:
            try:
                os.close(outgoing)
                os.setsid()
                drop_control_user(user)
                if os.read(incoming,1)!=b'X':os._exit(125)
                os.close(incoming)
                null=os.open('/dev/null',os.O_RDONLY | os.O_NOFOLLOW)
                os.dup2(null,0);os.dup2(stdout.fileno(),1);os.dup2(stderr.fileno(),2)
                os.closerange(3,int(os.sysconf('SC_OPEN_MAX')))
                os.chdir(str(Path(worker['manifest']['path']).parent))
                code='import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.storage.payload_control_worker import main;raise SystemExit(main())'
                workspace=Path(worker['manifest']['path']).parent
                env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/pkg/bin','HOME':str(workspace/'home'),
                     'TMPDIR':str(workspace/'tmp'),
                     'LC_ALL':'C','LANG':'C','TZ':'UTC','PYTHONDONTWRITEBYTECODE':'1'}
                os.execve(worker['python']['path'],[worker['python']['path'],'-I','-B','-c',code,worker['tools']['path'],
                          worker['manifest']['path'],claim['mountpoint'],json.dumps(claim['lock'],sort_keys=True)],env)
            except BaseException:os._exit(125)
        os.close(incoming)
        process=None
        try:
            process=startup_process(query,pid)
            save_record(journal/'child.json',process)
            if any(control_user_file(record['path'],user.pw_uid,name=='python')!=record for name,record in worker.items()):
                raise ValueError('payload control worker changed before execution admission')
            guard_owner(claim['lock'])
            save_record(journal/'exec-intent.json',{'schema':1,'child':process,'worker':worker,'mount':mounted})
            os.write(outgoing,b'X')
        finally:
            os.close(outgoing)
            waited,status=os.waitpid(pid,0)
            if process is not None:
                save_record(journal/'child-terminal.json',process|{'waited_pid':waited,'exit':os.waitstatus_to_exitcode(status)})
    if process is None or waited!=pid:
        raise ValueError('payload control worker has no original reaped process identity')
    for path in (journal/'worker.stdout',journal/'worker.stderr'):
        if path.stat().st_size>1024*1024:raise ValueError('payload control worker output exceeds its byte bound')
    output=load_json((journal/'worker.stdout').read_bytes())
    save_record(journal/'worker-result.json',output)
    if os.waitstatus_to_exitcode(status)!=0 or (journal/'worker.stderr').stat().st_size or output.get('status')!='PASS':
        raise ValueError('native mounted payload control worker did not pass')
    retired=retire_payload_control(journal,claim,query,current=True)
    return retired|{'control_pass':True,'worker':output}


def payload_control_operation(request):
    import fcntl
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    if (not isinstance(request,dict) or request.get('action') not in {'run','inspect','retire'}
            or set(request)!=({'schema','action','transaction','lock','worker'} if request['action']=='run' else {'schema','action','transaction','lock'})
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['transaction'],str) or re.fullmatch('[a-f0-9]{32}',request['transaction']) is None
            or platform.system() not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}):
        raise ValueError('invalid native VM payload control request')
    owner=guard_owner(request['lock'])
    base=Path(PAYLOAD_CONTROL_BASE)/request['transaction']
    journal=base/'journal'
    if request['action']=='inspect' and not os.path.lexists(base):
        parent=base.parent
        while not os.path.lexists(parent):parent=parent.parent
        root_path(parent,True)
        return {'schema':1,'state':'absent','transaction':request['transaction'],'lock':owner,'root_absent':True}
    if request['action']=='run' and not base.exists():
        worker=control_worker_inputs(request['worker'],owner['uid'])
        user=pwd.getpwuid(owner['uid'])
        mount,unmount=control_commands(platform.system(),base/'mount',user.pw_uid,user.pw_gid)
        root_directory(base,0o755);root_directory(journal,0o700)
        (base/'mount').mkdir(mode=0o700)
        if platform.system()=='OpenBSD':os.chown(base/'mount',user.pw_uid,user.pw_gid)
        query=startup_query(journal)
        controller=startup_process(query,os.getpid())
        claim={'schema':1,'transaction':request['transaction'],'lock':owner,'controller':controller,'worker':worker,
               'mountpoint':str(base/'mount'),'underlying':control_mount_signature(base/'mount'),'mount':mount,'unmount':unmount,
               'fixture':'mfs' if platform.system()=='OpenBSD' else 'tmpfs'}
        save_record(journal/'claim.json',claim)
        save_record(journal/'state.json',{'schema':1,'state':'prepared','transaction':request['transaction'],'controller':controller})
    else:
        root_path(journal,True)
        claim=root_record(journal/'claim.json')
        if claim['transaction']!=request['transaction'] or claim['lock']!=owner:
            raise ValueError('payload control transaction has a different original owner')
        if request['action']=='run':
            if control_worker_inputs(request['worker'],owner['uid'])!=claim['worker']:
                raise ValueError('payload control replay changed its original worker')
            return root_record(journal/'retired.json' if (journal/'retired.json').exists() else journal/'state.json')
    if request['action']=='inspect':return root_record(journal/'retired.json' if (journal/'retired.json').exists() else journal/'state.json')
    descriptor=os.open(journal/'guard',os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(descriptor,fcntl.LOCK_EX | fcntl.LOCK_NB)
        query=startup_query(journal)
        if (journal/'retired.json').exists():return root_record(journal/'retired.json')
        try:
            return run_payload_control(journal,claim,claim['worker'],query) if request['action']=='run' else retire_payload_control(journal,claim,query)
        except BaseException:
            save_record(journal/'state.json',{'schema':1,'state':'retained','transaction':claim['transaction'],'lock':owner,'mountpoint':claim['mountpoint']})
            raise
    finally:os.close(descriptor)
