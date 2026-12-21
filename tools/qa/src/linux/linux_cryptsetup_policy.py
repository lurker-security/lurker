"""Observe native LUKS create arguments without publishing raw arguments."""

import inspect

from .linux_vault_stage import vault_stage, vault_target
from .linux_guard import guard_owner,root_path
from .linux_lease_admission import trusted_process_executable
from .linux_lease_identity import lease_primitives_source
from .linux_loop_identity import storage_source_record
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_fds import linux_process_descriptors
from .linux_process_identity import linux_process_identity
from .linux_process_identity import linux_original_process_absence
from .linux_process_watch import linux_process_pidfd_witness
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.storage_commands import linux_create_cipher


def expected_cryptsetup_create(phase, *, profile=None, sector_bytes=None, mapper=None):
    backend, cipher = linux_create_cipher(profile)
    if sector_bytes is not None and (profile is not None or type(sector_bytes) is not int or sector_bytes != 512
                                     or phase == 'initialize'):
        raise ValueError('native create sector override requires the default UFS1 profile')
    policy = 'linux-default-aes-cli-create-v1' if profile is None else 'linux-explicit-luks-cli-create-v1'
    proof = {'policy': policy, 'phase': phase}
    if phase == 'initialize':
        performance = ({b'--perf-no_read_workqueue', b'--perf-no_write_workqueue', b'--perf-submit_from_crypt_cpus'}
                       if (backend, cipher) == ('luks', 'twofish') else set())
        version = 'luks1' if backend == 'luks1' else 'luks2'
        return {'type': version.encode()}, performance | {b'--disable-external-tokens'}, proof | {'type': version, 'readonly': False,
                    'credential_transport': 'native-tty', 'mapper': mapper,
                    **({'twofish_performance_flags': True} if performance else {})}
    if phase not in ('format', 'verify'):
        raise ValueError('unknown native create phase')
    version = 'luks1' if backend == 'luks1' else 'luks2'
    encryption = cipher + '-xts-plain64'
    time = 10000 if cipher == 'serpent' else 5000
    kdf = 'pbkdf2' if version == 'luks1' else 'argon2id'
    extra = {}
    if version == 'luks1':
        values = {'hash': 'sha512'}
        extra['kdf_hash'] = values['hash']
    else:
        memory = 2097152 if cipher == 'serpent' else 1048576
        values = {'memory': str(memory)}
        extra['memory_limit_kib'] = memory
        if cipher in ('serpent', 'twofish'):
            values['parallel'] = '4'
            extra['parallel_limit'] = 4
        if cipher == 'twofish':
            sector_bytes = 4096
    if sector_bytes is not None:
        values['sector_bytes'] = str(sector_bytes)
        extra['sector_bytes'] = sector_bytes
    values.update(type=version, cipher=encryption, key_bits='512', kdf=kdf, time=str(time))
    switches = {b'-v', b'--use-urandom', b'--batch-mode', b'--verify-passphrase'}
    return ({name: value.encode('ascii') for name, value in values.items()}, switches,
            proof | {'type': version, 'cipher': encryption, 'key_bits': 512, 'kdf': kdf,
                     'calibration_target_ms': time, 'random_source_option': 'urandom',
                     'interactive_verification': True, **extra})


def cryptsetup_create_policy(arguments,stage,phase,*,sector_bytes=None,profile=None):
    import os
    import re
    if (not isinstance(arguments,list) or not 1<=len(arguments)<=128 or any(type(value) is not bytes or b'\0' in value for value in arguments)
            or sum(len(value)+1 for value in arguments)>16384
            or not isinstance(stage,str) or len(os.fsencode(stage))>4096 or phase not in {'format','verify','initialize'}):
        raise ValueError('native create policy requires bounded arguments and one declared phase')
    if arguments[0] not in (b'cryptsetup',b'/usr/sbin/cryptsetup',b'/usr/bin/cryptsetup',b'/sbin/cryptsetup',b'/bin/cryptsetup'):
        raise ValueError('native create policy has a different tool invocation name')
    aliases={b'--type':'type',b'-c':'cipher',b'--cipher':'cipher',b'-s':'key_bits',b'--key-size':'key_bits',
             b'--pbkdf':'kdf',b'--pbkdf-memory':'memory',b'-i':'time',b'--iter-time':'time',
             b'--sector-size':'sector_bytes',b'--pbkdf-parallel':'parallel',b'--hash':'hash'}
    expected, required_switches, proof = expected_cryptsetup_create(phase, profile=profile, sector_bytes=sector_bytes)
    switches=required_switches
    values={};selected=set();positional=[];index=1
    while index<len(arguments):
        token=arguments[index]
        if token in aliases:
            key=aliases[token]
            if key in values or index+1>=len(arguments):raise ValueError('native crypto options repeat or omit a value')
            values[key]=arguments[index+1];index+=2
        elif token in switches:
            if token in selected:raise ValueError('native crypto options repeat a switch')
            selected.add(token);index+=1
        else:positional.append(token);index+=1
    if values != expected or selected != required_switches:
        raise ValueError(f'native {phase} options differ from the frozen interactive LUKS create policy')
    if phase in {'format','verify'}:
        if positional!=[b'luksFormat',os.fsencode(stage)]:
            raise ValueError('native format does not name its original staged file')
        return proof
    if (len(positional)!=3 or positional[:2]!=[b'open',os.fsencode(stage)]
            or re.fullmatch(rb'lurker_[A-Za-z0-9_-]{1,120}',positional[2]) is None):
        raise ValueError('native initialization options differ from the frozen writable interactive open')
    return proof | {'mapper': positional[2].decode('ascii')}


def native_cryptsetup_tool():
    import hashlib
    import os
    from pathlib import Path
    import shutil
    path=shutil.which('cryptsetup',path='/usr/sbin:/usr/bin:/sbin:/bin')
    if path is None:raise ValueError('native cryptsetup prerequisite is unavailable')
    path=root_path(Path(path).resolve(strict=True));fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if before.st_size<=0 or before.st_size>512*1024*1024 or before.st_mode&0o111!=0o111:
            raise ValueError('native cryptsetup executable has invalid bounded geometry')
        digest=hashlib.sha256();size=0
        while size<=before.st_size:
            block=os.read(fd,min(1024*1024,before.st_size+1-size))
            if not block:break
            size+=len(block);digest.update(block)
        stable=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,value.st_nlink,
                             value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if size!=before.st_size or stable(before)!=stable(os.fstat(fd)) or stable(before)!=stable(path.lstat()):
            raise ValueError('native cryptsetup executable changed during admission')
        return {'path':str(path),'sha256':digest.hexdigest()}
    finally:os.close(fd)


def linux_cryptsetup_invocation(client,crypto,stage,source,phase,*,owner,prompt=None,
                                sector_bytes=None,profile=None,allow_confirmed_reboot=False):
    import os
    from pathlib import Path
    if (os.geteuid()!=0 or not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in source.values()) or source['mode']!=0o100600
            or source['links']!=1 or source['bytes']!=536870912 or source['uid']<=0 or not source['device'] or not source['inode']
            or not isinstance(stage,str) or str(Path(stage))!=stage or not Path(stage).is_absolute()
            or '..' in Path(stage).parts or len(os.fsencode(stage))>4096 or any(ord(c)<32 for c in stage)
            or client.get('uids')!=[source['uid']]*4):
        raise ValueError('native invocation requires its original private smoke source and caller')
    tool=native_cryptsetup_tool();executable=trusted_process_executable(crypto['pid'],tool['path'],tool['sha256'])
    ancestry=linux_original_ancestry(crypto,client,source['uid'])
    parent=open_mount_directory(str(Path(stage).parent));fd=None
    try:
        fd=os.open(Path(stage).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        original=os.fstat(fd)
        if storage_source_record(original)!=source:raise ValueError('native invocation has a different original staged source')
        def arguments():
            descriptor=os.open('/proc/'+str(crypto['pid'])+'/cmdline',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            try:raw=os.read(descriptor,16385)
            finally:os.close(descriptor)
            if len(raw)>16384 or not raw.endswith(b'\0'):raise ValueError('native crypto argument metadata is incomplete or oversized')
            return raw[:-1].split(b'\0')
        def observe_policy():
            argv = arguments()
            target = vault_target(argv, client, stage, source, phase, owner, prompt=prompt,
                                  allow_confirmed_reboot=allow_confirmed_reboot)
            return target, cryptsetup_create_policy(argv,target,phase,sector_bytes=sector_bytes,profile=profile)
        target, policy = observe_policy()
        descriptors=linux_process_descriptors(crypto['pid'])
        source_fds=[entry['fd'] for entry in descriptors if entry['kind']=='regular'
                    and {key:entry[key] for key in source}==source and not entry['flags']&0x200000]
        stable=lambda value:(storage_source_record(value),value.st_mtime_ns,value.st_ctime_ns)
        identity=lambda value:{key:item for key,item in value.items() if key!='state'}
        if (observe_policy() != (target, policy)
                or [identity(p) for p in linux_original_ancestry(crypto,client,source['uid'])]!=[identity(p) for p in ancestry]
                or trusted_process_executable(crypto['pid'],tool['path'],tool['sha256'])!=executable
                or stable(original)!=stable(os.fstat(fd))
                or stable(original)!=stable(os.stat(Path(stage).name,dir_fd=parent,follow_symlinks=False))):
            raise ValueError('native create invocation changed during observation')
        return {'schema':1,'system':'Linux','boot':client['boot'],'scope':'native-cryptsetup-invocation',
                'client':client,'crypto':crypto,'ancestry':ancestry,'executable':executable,'stage':stage,'source':source,
                'source_fds':source_fds,'policy':policy,'invocation_policy_proven':True,'format_completion_proven':False}
    finally:
        if fd is not None:os.close(fd)
        os.close(parent)


def observe_cli_create_invocation(request, *, allow_confirmed_reboot=False):
    import os
    from pathlib import Path
    import re
    required = {'schema','lock','image','stage','source','client','cli_sha256','phase','watcher','previous_format'}
    if (not isinstance(request,dict) or not required <= set(request) <= required | {'sector_bytes', 'profile', 'prompt'}
            or type(request['schema']) is not int or request['schema']!=1 or request['phase'] not in {'format','verify','initialize'}
            or any(request[key] is None for key in ('profile', 'sector_bytes') if key in request)):
        raise ValueError('CLI create invocation differs from its fixed request')
    options = {key: request[key] for key in ('sector_bytes', 'profile') if key in request}
    expected_cryptsetup_create(request['phase'], **options)
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot)
    client=request['client'];image=Path(request['image']);stage=Path(request['stage'])
    if (client.get('uids')!=[owner['uid']]*4 or client.get('boot')!=owner['boot']
            or stage.parent.parent != image.parent or stage.name != 'container'
            or re.fullmatch(r'\.lurker-vault-[A-Za-z0-9]{6}', stage.parent.name) is None):
        raise ValueError('CLI create invocation has a foreign caller or publication stage')
    previous=request['previous_format'];absence=None
    if request['phase']=='initialize':
        if (not isinstance(previous,dict) or previous.get('uids')!=[owner['uid']]*4 or previous.get('boot')!=owner['boot']
                or previous.get('namespaces')!=client.get('namespaces')):
            raise ValueError('initialization requires its original caller-owned format process')
        absence=linux_original_process_absence(previous)
        if not absence['original_absent']:raise ValueError('original format process remains present before initialization')
    elif previous is not None:raise ValueError('format prompts do not accept a previous-process selector')
    cli=trusted_process_executable(client['pid'],'/usr/lib/lurker/bin/lurker',request['cli_sha256'])
    tool=native_cryptsetup_tool();entries=[p for p in Path('/proc').iterdir() if p.name.isascii() and p.name.isdecimal()]
    if len(entries)>100000:raise ValueError('native create process inventory exceeds its bound')
    matches=[]
    for entry in entries:
        try:
            if os.readlink(entry/'exe')!=tool['path']:continue
            crypto=linux_process_identity(int(entry.name))
            if crypto['uids']!=[0 if request['phase']=='initialize' else owner['uid']]*4:continue
            try:linux_original_ancestry(crypto,client,owner['uid'])
            except ValueError:continue
            try:value=linux_cryptsetup_invocation(client,crypto,str(stage),request['source'],request['phase'],
                                                  owner=owner, prompt=request.get('prompt'),
                                                  allow_confirmed_reboot=allow_confirmed_reboot, **options)
            except ValueError:continue
            matches.append((value,crypto))
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matches)!=1:raise ValueError('CLI create has no unique native invocation for its original stage and policy')
    proof,crypto=matches[0];watcher=request['watcher'];witness=None
    if watcher is not None:
        if (not isinstance(watcher,dict) or set(watcher)!={'process','fd'} or not isinstance(watcher['process'],dict)
                or watcher['process'].get('uids')!=[owner['uid']]*4 or watcher['process'].get('pid')!=client.get('ppid')):
            raise ValueError('create process watcher is not the original CLI guardian')
        witness=linux_process_pidfd_witness(watcher['process'],watcher['fd'],crypto,crypto['uids'][0])
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
    if trusted_process_executable(client['pid'],cli['path'],cli['sha256'])!=cli:
        raise ValueError('original installed CLI changed during invocation admission')
    return proof|{'client_executable':cli,'watcher':witness,'previous_format_absence':absence}


def cryptsetup_policy_primitives_source(*, allow_confirmed_reboot=False):
    source=lease_primitives_source(allow_confirmed_reboot=allow_confirmed_reboot)+'\n'+'\n'.join(inspect.getsource(function) for function in
              (trusted_process_executable,linux_original_ancestry,linux_process_pidfd_witness,linux_create_cipher,
               vault_stage, vault_target, expected_cryptsetup_create,cryptsetup_create_policy,native_cryptsetup_tool,
               linux_cryptsetup_invocation,observe_cli_create_invocation))
    if len(source.encode())>=128*1024:raise ValueError('native invocation library exceeds its bound')
    return source


def administrator_create_policy_source(*, allow_confirmed_reboot=False):
    return cryptsetup_policy_primitives_source(allow_confirmed_reboot=allow_confirmed_reboot)+'''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('native create request exceeds its bound')
 print(json.dumps(observe_cli_create_invocation(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native create policy refused'},sort_keys=True))
 raise SystemExit(1)
'''
