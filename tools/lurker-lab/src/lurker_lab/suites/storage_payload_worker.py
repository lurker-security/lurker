"""Supervised login-user actions on an independently admitted encrypted Linux mount."""

import json
import os
from pathlib import Path
import platform
import re
import stat
import sys

from lurker_lab.common.records import atomic_json,json_bytes
from .bundles import load_json
from .linux_guard import administrator_python
from .linux_storage_identity import administrator_storage_source
from .mounted_identity import MountGuard
from .mounted_payload import PayloadFailure,run_payload_phase
from .mounted_namespace import run_namespace_phase
from .payload_inputs import load_payload_inputs
from . import native_probe


def storage_payload_manifest(path):
    if (os.geteuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid() or platform.system()!='Linux'):
        raise ValueError('encrypted mounted payload requires permanent native login-user credentials')
    path=Path(path)
    if not path.is_absolute() or path!=path.resolve(strict=True):
        raise ValueError('encrypted mounted payload manifest is not bounded and canonical')
    descriptor=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or info.st_mode&0o022 or info.st_size>32768):
            raise ValueError('encrypted mounted payload manifest has an unsafe file identity')
        raw=os.read(descriptor,32769)
        stable=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,value.st_nlink,
                             value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if len(raw)!=info.st_size or stable(info)!=stable(os.fstat(descriptor)) or stable(info)!=stable(path.lstat()):
            raise ValueError('encrypted mounted payload manifest changed during its bounded read')
        value=load_json(raw)
    finally:os.close(descriptor)
    if (not isinstance(value,dict) or set(value)!={'schema','profile','transaction','phase','uid','gid','sudo','inputs','journal','chain_request','expected_chain'}
            or type(value['schema']) is not int or value['schema']!=1 or type(value['uid']) is not int or value['uid']!=os.getuid()
            or type(value['gid']) is not int or value['gid']!=os.getgid()
            or value['phase'] not in {'write','namespace','append','verify'}
            or value['profile'] not in {'installed-linux-storage-v1','native-linux-encrypted-control-v1'}
            or not isinstance(value['transaction'],str) or re.fullmatch('[a-f0-9]{32}',value['transaction']) is None
            or value['sudo']!='/usr/bin/sudo'):
        raise ValueError('encrypted mounted payload differs from its fixed assigned profile')
    request=value['chain_request'];expected=value['expected_chain']
    if (not isinstance(request,dict) or set(request)!={'schema','lock','image','expected_image','loop','mountpoint','expected_mount'}
            or type(request['schema']) is not int or request['schema']!=1 or not isinstance(request['lock'],dict)
            or request['lock'].get('uid')!=os.getuid() or not isinstance(expected,dict)
            or expected.get('system')!='Linux' or expected.get('source')!=request['expected_image']
            or expected.get('mount')!=request['expected_mount'] or expected.get('image')!=request['image']
            or expected.get('loop',{}).get('loop')!=request['loop']
            or expected.get('btrfs',{}).get('filesystem')!='btrfs'
            or expected.get('profile',{}).get('cipher')!='aes-xts-plain64'
            or expected.get('mapper',{}).get('target',{}).get('target')!='crypt'):
        raise ValueError('encrypted mounted payload lacks its complete original native source chain')
    root='/var/db/lurker-lab/'+('storage-fixtures/' if value['profile']=='installed-linux-storage-v1' else 'encrypted-controls/')+value['transaction']
    if (request['image']!=root+'/source/image' or request['mountpoint']!=root+'/mnt'
            or (value['profile']=='native-linux-encrypted-control-v1' and request['lock'].get('token')!=value['transaction'])):
        raise ValueError('encrypted mounted payload changed its independently owned fixture paths')
    journal=Path(value['journal'])
    if (not journal.is_absolute() or str(journal)!=value['journal'] or journal.is_relative_to(Path(root))
            or journal.parent!=journal.parent.resolve(strict=True)):
        raise ValueError('encrypted mounted payload journal must be new and outside the tested storage')
    return value


def run_storage_payload(manifest,result):
    journal=Path(manifest['journal']);journal.mkdir(mode=0o700)
    atomic_json(journal/'manifest.json',manifest)
    inputs=load_payload_inputs(manifest['inputs']);sequence=0
    def chain(label):
        nonlocal sequence
        sequence+=1;packet=journal/('request-'+str(sequence)+'.json');atomic_json(packet,manifest['chain_request'])
        observed=native_probe.native_query(journal,label,
            ['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','storage-payload-read',str(packet),
             manifest['sudo'],'-n',administrator_python(),'-I','-S','-B','-c',administrator_storage_source()],timeout=120,limit=65536)
        value=load_json(Path(observed['stdout']['path']).read_bytes())
        if observed['exit']!=0 or Path(observed['stderr']['path']).stat().st_size:
            raise ValueError('encrypted mounted payload source authority refused')
        def stable(observation):
            if not isinstance(observation,dict) or not isinstance(observation.get('btrfs'),dict):
                raise ValueError('encrypted mounted payload source authority has malformed facts')
            return observation|{'btrfs':{key:item for key,item in observation['btrfs'].items() if key!='bytes_used'}}
        if json_bytes(stable(value))!=json_bytes(stable(manifest['expected_chain'])):
            raise ValueError('encrypted mounted payload original source chain changed')
        result['source_'+label]=value
        return value
    observed=chain('before')
    mount=observed['mount']
    if (mount['filesystem']!='btrfs' or mount['readonly'] or mount['root']['uid']!=os.getuid()
            or mount['root']['gid']!=os.getgid() or mount['root']['mode']!=0o40700):
        raise ValueError('encrypted mounted payload root lacks its private writable caller identity')
    with MountGuard(manifest['chain_request']['mountpoint'],mount,os.getuid()) as guard:
        primary=None
        try:
            if manifest['phase']=='namespace':
                result['receipt']=run_namespace_phase(guard,inputs,'write',journal/'namespace')
            else:result['receipt']=run_payload_phase(guard,inputs,manifest['phase'],journal/manifest['phase'])
        except BaseException as error:
            primary=error
            if isinstance(error,PayloadFailure):result['receipt']=error.receipt
        finally:
            try:chain('after')
            except BaseException as error:
                result['source_after_error_type']=type(error).__name__
                if isinstance(error,native_probe.NativeProbeTimeout):result['retained_native_probe']=error.activity
                if primary is None:raise
        if primary is not None:raise primary
    result['status']='PASS'


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    result={'schema':1,'scope':'encrypted-mounted-payload','status':'FAIL','product_qualification':False,
            'pid':os.getpid(),'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),
            'receipt':None,'native_children_terminal':False}
    try:
        if len(args)!=1:raise ValueError('encrypted mounted payload requires its fixed manifest')
        manifest=storage_payload_manifest(args[0]);result.update(profile=manifest['profile'],phase=manifest['phase'])
        run_storage_payload(manifest,result)
    except BaseException as error:
        result['error_type']=type(error).__name__
        if isinstance(error,native_probe.NativeProbeTimeout):result['retained_native_probe']=error.activity
    finally:
        # A phase timeout does not grant permission to signal, close the mount,
        # or restart a child. The parent case keeps this original worker handle.
        for child in native_probe._probe_children:child.wait()
        result['native_children_terminal']=True
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
