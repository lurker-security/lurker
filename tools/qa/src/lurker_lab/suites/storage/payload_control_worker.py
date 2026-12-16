"""Login-user memory-filesystem control using the real fixed storage payload."""

import json
import os
from pathlib import Path
import platform
import sys

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.file_crypto.isolation_authority import administrator_python
from lurker_lab.common.mount_paths import open_mount_directory
from .mount_probe import NativeMountProbe, compile_mount_probe
from .mounted_identity import MountGuard, mounted_identity
from .mounted_payload import PayloadFailure, run_payload_phase
from .mounted_namespace import NamespaceFailure, run_namespace_phase
from .mount_privacy import validate_privacy_denials
from .mount_privacy_program import administrator_mount_privacy_source
from lurker_lab.common.checks import native_probe
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source
from .payload_inputs import load_payload_inputs


def control_manifest(path):
    if os.geteuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():
        raise ValueError('payload control worker requires permanent login-user credentials')
    path=Path(path)
    if not path.is_absolute() or path!=path.resolve(strict=True) or path.stat().st_size>16384:
        raise ValueError('payload control manifest is not its bounded canonical file')
    value=load_json(path.read_bytes())
    if (not isinstance(value,dict) or set(value)-{'profile'}!={'schema','uid','system','inputs','journal','compiler','sudo'}
            or type(value['schema']) is not int or value['schema']!=1
            or type(value['uid']) is not int or value['uid']!=os.getuid()
            or value['system']!=platform.system() or value['system'] not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
            or not isinstance(value['inputs'],str) or not isinstance(value['journal'],str)
            or not isinstance(value['compiler'],str) or not Path(value['compiler']).is_absolute()):
        raise ValueError('payload control manifest differs from its assigned native VM')
    if value['sudo'] not in {'/usr/bin/sudo','/usr/local/bin/sudo','/usr/pkg/bin/sudo'}:
        raise ValueError('payload control observer requires the assigned native sudo')
    value.setdefault('profile','payload-v1')
    if not isinstance(value['profile'],str) or value['profile'] not in {'payload-v1','namespace-v1','privacy-v1','sqlite-v1'}:
        raise ValueError('payload control profile is not implemented')
    journal=Path(value['journal'])
    if not journal.is_absolute() or str(journal)!=value['journal'] or journal.parent!=journal.parent.resolve(strict=True):
        raise ValueError('payload control journal must be canonical and exclusive')
    return value


def run_control(manifest, mountpoint, owner, result):
    if type(owner.get('uid')) is not int or owner['uid']!=os.getuid():
        raise ValueError('payload control owner differs from the login-user worker')
    sqlite = manifest['profile'] == 'sqlite-v1'
    inputs=None if sqlite else load_payload_inputs(manifest['inputs'])
    journal=Path(manifest['journal']);journal.mkdir(mode=0o700)
    result['journal']=str(journal)
    atomic_json(journal/'manifest.json',manifest)
    counter=0
    def query(argv):
        nonlocal counter
        counter+=1
        observed=native_probe.native_query(journal,'worker-'+str(counter),argv,timeout=60,limit=1024*1024)
        return {'exit':observed['exit'],'stdout':Path(observed['stdout']['path']).read_text(),
                'stderr':Path(observed['stderr']['path']).read_text()}

    def authority(path):
        request=journal/('authority-'+str(counter+1)+'.json')
        atomic_json(request,{'schema':1,'path':path,'lock':owner})
        shell='request=$1; shift; exec "$@" < "$request"'
        observed=query(['/bin/sh','-c',shell,'payload-mount-read',str(request),manifest['sudo'],'-n',
                        administrator_python('OpenBSD'),'-I','-S','-B','-c',administrator_mount_source()])
        if observed['exit']!=0 or observed['stderr']:
            raise ValueError('payload control native mount authority did not complete')
        return load_json(observed['stdout'].encode('utf-8'))

    def privacy_control():
        transaction=Path(mountpoint).parent.name
        request=journal/'privacy-request.json'
        atomic_json(request,{'schema':1,'transaction':transaction,'lock':owner})
        shell='request=$1; shift; exec "$@" < "$request"'
        observed=query(['/bin/sh','-c',shell,'mount-privacy-read',str(request),manifest['sudo'],'-n',
                        administrator_python(platform.system()),'-I','-S','-B','-c',
                        administrator_mount_privacy_source(platform.system())])
        value=load_json(observed['stdout'].encode('utf-8'));result['privacy']=value
        if (observed['exit']!=0 or observed['stderr'] or value.get('status')!='PASS'
                or value.get('scope')!='native-memory-fixture-privacy-control' or value.get('product_qualification') is not False
                or value.get('transaction')!=transaction or value.get('mount_unchanged') is not True
                or value.get('worker_exited_zero') is not True or value.get('original_child_absent') is not True
                or value['identity']['uid'] in {0,os.getuid()} or value['identity']['euid']!=value['identity']['uid']):
            raise ValueError('unrelated-account memory-fixture privacy control did not pass')
        validate_privacy_denials(value['identity'],mountpoint)
        return value

    probe=None
    if platform.system()!='Linux':
        compiled=compile_mount_probe(journal/'native-build',manifest['compiler'],query)
        atomic_json(journal/'compiled.json',compiled)
        # sudo is supplied separately by the assigned host identity. It is
        # used only by the fixed read-only OS-Python OpenBSD observer.
        probe=NativeMountProbe(compiled,authority if platform.system()=='OpenBSD' else None)
    descriptor=open_mount_directory(mountpoint)
    try:expected=mounted_identity(mountpoint,descriptor,probe)
    finally:os.close(descriptor)
    filesystem='mfs' if platform.system()=='OpenBSD' else 'tmpfs'
    if expected['filesystem']!=filesystem or expected['readonly'] or expected['root']['uid']!=os.getuid():
        raise ValueError('payload control requires the assigned writable native memory filesystem')
    result['mount']=expected
    with MountGuard(mountpoint,expected,os.getuid(),probe) as guard:
        profile_identity = None
        for phase in ('write','append','verify'):
            if sqlite:
                from .mounted_sqlite import run_mounted_sqlite
                value = run_mounted_sqlite(guard,phase,journal/phase,profile_identity)
                profile_identity = value['profile_identity']
            else:
                value = run_payload_phase(guard,inputs,phase,journal/phase)
            result['phases'].append(value)
            if phase=='write' and manifest['profile'] in {'namespace-v1','privacy-v1'}:
                result['namespace']=run_namespace_phase(guard,inputs,'write',journal/'namespace')
                if manifest['profile']=='privacy-v1':
                    guard.check(True)
                    privacy_control()
                    guard.check(True)
    result['status']='PASS'


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    result={'schema':1,'scope':'native-harness-control','product_qualification':False,'pid':os.getpid(),
            'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups(),'status':'FAIL','phases':[],
            'native_children_terminal':False}
    try:
        if len(args)!=3:raise ValueError('payload control requires its fixed manifest, mount and owner')
        manifest=control_manifest(args[0])
        result['profile']=manifest['profile']
        owner=load_json(args[2].encode('utf-8'))
        run_control(manifest,args[1],owner,result)
    except BaseException as error:
        result['error_type']=type(error).__name__
        if isinstance(error,NamespaceFailure):result['namespace']=error.receipt
        elif isinstance(error,PayloadFailure):result['phases'].append(error.receipt)
    finally:
        # Observation deadlines never authorize a restart, signal or unmount.
        # Wait for each original inspection child before publishing terminality.
        for child in native_probe._probe_children:child.wait()
        result['native_children_terminal']=True
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
