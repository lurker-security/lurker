"""Supervised login-user actions on an independently admitted native encrypted mount."""

import json
import os
from pathlib import Path
import platform
import re
import stat
import sys

from lurker_lab.common.records import atomic_json,json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.dragonfly.dragonfly_luks1_chain import dragonfly_chain_matches
from lurker_lab.suites.dragonfly.dragonfly_mount import administrator_dragonfly_mount_source
from lurker_lab.suites.dragonfly.dragonfly_storage_fixture import administrator_dragonfly_fixture_source
from lurker_lab.suites.linux.linux_guard import administrator_python
from lurker_lab.suites.linux.linux_ntfs_identity import NTFS_MOUNTS
from lurker_lab.suites.linux.linux_state import linux_mount_type
from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source, linux_storage_route
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_FUSE_FILESYSTEMS
from lurker_lab.suites.freebsd.freebsd_storage_identity import FREEBSD_GELI_FILESYSTEMS, administrator_freebsd_storage_source
from lurker_lab.suites.freebsd.freebsd_storage_smoke import (freebsd_ext4_mount_matches, freebsd_fuse_mount_matches,
                                   freebsd_hammer2_mount_matches, freebsd_zfs_mount_matches)
from lurker_lab.suites.packages.pkg_program import administrator_python as freebsd_administrator_python
from .mount_probe import NativeMountProbe, compile_mount_probe
from .mounted_identity import MountGuard, mounted_mode_matches
from .mounted_payload import PayloadFailure,run_payload_phase
from .mounted_namespace import run_namespace_phase
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS, CGD_REFUSE_FILESYSTEMS, cgd_mount_names
from lurker_lab.suites.netbsd.netbsd_guard import administrator_python as netbsd_administrator_python
from lurker_lab.suites.netbsd.netbsd_guard import boot_identity as netbsd_boot_identity
from lurker_lab.suites.netbsd.netbsd_storage_fixture import administrator_netbsd_fixture_source
from lurker_lab.suites.netbsd.netbsd_storage_smoke import netbsd_chain_matches
from lurker_lab.suites.openbsd.openbsd_crypto_chain import openbsd_chain_matches
from lurker_lab.common.openbsd_guard import administrator_python as openbsd_administrator_python
from lurker_lab.common.openbsd_guard import boot_identity as openbsd_boot_identity
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source
from lurker_lab.suites.openbsd.openbsd_storage_fixture import administrator_openbsd_fixture_source
from .payload_inputs import load_payload_inputs
from lurker_lab.suites.packages.pkg_guard import pkg_boot_identity
from .storage_payload_profile import (DRAGONFLY_CONFIGURED_CLOSE, DRAGONFLY_REBOOT, NETBSD_CONFIGURED_CLOSE, NETBSD_FFS1, NETBSD_REBOOT, NETBSD_ZFS_REBOOT,
                                      OPENBSD_CONFIGURED_CLOSE, OPENBSD_REBOOT, SQLITE_PROFILES,
                                      stable_storage_chain, storage_payload_profile)
from lurker_lab.common.checks import native_probe


def storage_payload_manifest(path):
    if (os.geteuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid()
            or platform.system() not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}):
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
    policy=storage_payload_profile(value.get('profile') if isinstance(value,dict) else None)
    sqlite = value['profile'] in SQLITE_PROFILES
    required={'schema','profile','transaction','phase','uid','gid','sudo','journal','chain_request','expected_chain',
              'expected_profile' if sqlite else 'inputs'}
    if policy['system'] != 'Linux':required.add('compiler')
    if (not isinstance(value,dict) or set(value)!=required or policy['system']!=platform.system()
            or type(value['schema']) is not int or value['schema']!=1 or type(value['uid']) is not int or value['uid']!=os.getuid()
            or type(value['gid']) is not int or value['gid']!=os.getgid()
            or value['phase'] not in ({'write','append','verify'} if sqlite else {'write','namespace','append','verify'})
            or not isinstance(value['transaction'],str) or re.fullmatch('[a-f0-9]{32}',value['transaction']) is None
            or value['sudo']!=policy['sudo']):
        raise ValueError('encrypted mounted payload differs from its fixed assigned profile')
    if sqlite and (value['phase']=='write' and value['expected_profile'] is not None
                   or value['phase']!='write' and not isinstance(value['expected_profile'],dict)):
        raise ValueError('encrypted SQLite phase has a different original database identity')
    if policy.get('confirmed_boot') and value['phase'] == 'namespace':
        raise ValueError('the reboot payload profile requires a write, append or verification phase')
    request=value['chain_request'];expected=value['expected_chain']
    native_key = {'Linux': 'loop', 'FreeBSD': 'md'}.get(policy['system'], 'transaction')
    fields={'schema','lock','image','expected_image',native_key,'mountpoint','expected_mount'}
    if 'ufs' in policy or 'native_filesystem' in policy:
        fields.add('filesystem')
    if (not isinstance(request,dict) or set(request)!=fields
            or type(request['schema']) is not int or request['schema']!=1 or not isinstance(request['lock'],dict)
            or request['lock'].get('uid')!=os.getuid() or not isinstance(expected,dict)
            or expected.get('system')!=policy['system'] or expected.get('source')!=request['expected_image']
            or expected.get('mount')!=request['expected_mount'] or expected.get('image')!=request['image']):
        raise ValueError('encrypted mounted payload lacks its complete original native source chain')
    if policy['system']=='Linux':
        route=linux_storage_route(request,request['lock'],allow_ufs='ufs' in policy,
                                  native_filesystem=policy.get('native_filesystem'))
        kind=route['type']
        storage_format = policy.get('luks_format', 'luks2')
        profile = expected.get('profile', {})
        if storage_format == 'tcrypt':
            profile_matches = profile == {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
        else:
            profile_matches = profile.get('format') == storage_format and profile.get('cipher') == 'aes-xts-plain64'
        if (kind!=policy.get('ufs',policy['filesystem']) or expected.get('loop',{}).get('loop')!=request['loop']
                or expected.get(kind,{}).get('filesystem')!=kind
                or not profile_matches
                or expected.get('mapper',{}).get('target',{}).get('target')!='crypt'):
            raise ValueError('encrypted mounted payload lacks its original Linux crypt source chain')
        if kind=='ufs2' and expected[kind].get('driver',{}).get('executable',{}).get('sha256')!=route['driver_sha256']:
            raise ValueError('encrypted UFS2 payload driver differs from the preflight digest')
    elif policy['system'] == 'FreeBSD':
        keyfile = policy.get('credential') == 'keyfile'
        version = policy.get('inner_filesystem', 'ufs2')
        fuse = version in FREEBSD_FUSE_FILESYSTEMS
        if (set(FREEBSD_GELI_FILESYSTEMS) & expected.keys() != {version}
                or not all(isinstance(expected.get(name),dict) for name in ('md','geli',version,'profile','mount','geli_node'))
                or not isinstance(request['md'],str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})',request['md']) is None
                or expected['md'].get('unit')!=request['md'] or expected['geli'].get('consumer')!=request['md']
                or expected['geli'].get('path')!='/dev/'+request['md']+'.eli' or expected['geli'].get('readonly') is not False
                or expected['geli'].get('bytes')!=536866816 or expected[version].get('filesystem')!=version
                or not isinstance(expected['mount'].get('root'), dict)
                or (version in {'ufs1', 'ufs2'} and (expected[version].get('mount_id') != expected['mount'].get('mount_id')
                    or expected['mount'].get('filesystem') != 'ufs'
                    or expected['geli_node'].get('rdevice') != expected['mount']['root'].get('device')))
                or (fuse and not freebsd_fuse_mount_matches(expected, version))
                or (version == 'ext4' and not freebsd_ext4_mount_matches(expected))
                or (version == 'hammer2' and not freebsd_hammer2_mount_matches(expected))
                or (version == 'zfs' and not freebsd_zfs_mount_matches(expected))
                or expected['profile'].get('format')!='geli' or expected['profile'].get('cipher')!='aes-xts'
                or expected['profile'].get('iterations') != (-1 if keyfile else 600000)
                or keyfile and expected['profile'].get('kdf') != 'keyfile'
                or expected['profile'].get('metadata_checksum_valid') is not True):
            raise ValueError(f'encrypted mounted payload lacks its original FreeBSD GELI/{version.upper()} source chain')
    else:
        claim = {'source': request['expected_image'], 'profile': expected.get('profile'),
                 'image': request['image'], 'mountpoint': request['mountpoint']}
        if policy['system'] in {'NetBSD', 'DragonFly'} and 'inner_filesystem' in policy:
            claim['filesystem'] = policy['inner_filesystem']
        elif policy['system'] == 'OpenBSD':
            claim['filesystem'] = policy.get('inner_filesystem', 'ufs2')
        filesystem = claim.get('filesystem')
        netbsd_route = 'NetBSD CGD/' + (filesystem.upper() if filesystem in CGD_DISKLABEL_MOUNTS else 'FFS')
        dragonfly_route = 'DragonFly LUKS1/' + (filesystem or 'ufs1').upper()
        matches, native = {'NetBSD': (netbsd_chain_matches, netbsd_route),
                           'OpenBSD': (openbsd_chain_matches, 'OpenBSD CRYPTO/FFS'),
                           'DragonFly': (dragonfly_chain_matches, dragonfly_route)}[policy['system']]
        reboot_boot = {NETBSD_REBOOT: netbsd_boot_identity, NETBSD_ZFS_REBOOT: netbsd_boot_identity, OPENBSD_REBOOT: openbsd_boot_identity,
                       DRAGONFLY_REBOOT: pkg_boot_identity}.get(value['profile'])
        boot = reboot_boot() if reboot_boot else request['lock'].get('boot')
        if request['transaction'] != value['transaction'] or not matches(expected, claim, boot):
            raise ValueError(f'encrypted mounted payload lacks its original {native} source chain')
    if policy['system'] != 'Linux' and (not isinstance(value['compiler'], str) or not Path(value['compiler']).is_absolute()):
        raise ValueError('encrypted mounted payload lacks its native descriptor probe compiler')
    root='/srv/build/lurker/protected/lab/'+policy['directory']+'/'+value['transaction']
    if (request['image']!=root+'/source/image' or request['mountpoint']!=root+'/mnt'
            or (policy['native_control'] and request['lock'].get('token')!=value['transaction'])):
        raise ValueError('encrypted mounted payload changed its independently owned fixture paths')
    journal=Path(value['journal'])
    if (not journal.is_absolute() or str(journal)!=value['journal'] or journal.is_relative_to(Path(root))
            or journal.parent!=journal.parent.resolve(strict=True)):
        raise ValueError('encrypted mounted payload journal must be new and outside the tested storage')
    return value


def run_storage_payload(manifest,result):
    journal=Path(manifest['journal']);journal.mkdir(mode=0o700)
    atomic_json(journal/'manifest.json',manifest)
    sqlite = manifest['profile'] in SQLITE_PROFILES
    inputs=None if sqlite else load_payload_inputs(manifest['inputs']);sequence=0
    policy=storage_payload_profile(manifest['profile'])
    system = policy['system']
    if system == 'Linux':
        python = administrator_python()
        program = administrator_storage_source(allow_ufs='ufs' in policy,native_filesystem=policy.get('native_filesystem'),
                                               luks_format=policy.get('luks_format','luks2'),
                                               allow_confirmed_reboot=policy.get('confirmed_boot', False))
    elif system == 'FreeBSD':
        python = freebsd_administrator_python()
        program = administrator_freebsd_storage_source(credential=policy.get('credential', 'passphrase'),
                                                       filesystem=policy.get('inner_filesystem', 'ufs2'))
    elif system == 'NetBSD':
        python = netbsd_administrator_python()
        program = administrator_netbsd_fixture_source(configured_close=manifest['profile'] == NETBSD_CONFIGURED_CLOSE,
                                                      ffs1=manifest['profile'] == NETBSD_FFS1,
                                                      allow_reboot=manifest['profile'] in {NETBSD_REBOOT, NETBSD_ZFS_REBOOT})
    elif system == 'DragonFly':
        python = freebsd_administrator_python()
        reboot_options = {'allow_reboot': True} if manifest['profile'] == DRAGONFLY_REBOOT else {}
        program = administrator_dragonfly_fixture_source(configured_close=manifest['profile'] == DRAGONFLY_CONFIGURED_CLOSE,
                                                         filesystem=policy.get('inner_filesystem', 'ufs1'), **reboot_options)
    else:
        python = openbsd_administrator_python()
        reboot_options = {'allow_reboot': True} if manifest['profile'] == OPENBSD_REBOOT else {}
        program = administrator_openbsd_fixture_source(configured_close=manifest['profile'] == OPENBSD_CONFIGURED_CLOSE,
                                                       filesystem=policy.get('inner_filesystem', 'ufs2'), **reboot_options)
    request = manifest['chain_request']
    if system in {'NetBSD', 'OpenBSD', 'DragonFly'}:
        request = {name: request[name] for name in ('schema', 'lock', 'transaction', 'expected_mount')}
        request['action'] = 'observe-payload'
        if system == 'NetBSD' and 'inner_filesystem' in policy:
            request['filesystem'] = policy['inner_filesystem']

    def observe(label, authority, data):
        nonlocal sequence
        sequence+=1;packet=journal/('request-'+str(sequence)+'.json');atomic_json(packet,data)
        observed=native_probe.native_query(journal,label,
            ['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','storage-payload-read',str(packet),
             manifest['sudo'],'-n',python,'-I','-S','-B','-c',authority],timeout=120,limit=65536)
        value=load_json(Path(observed['stdout']['path']).read_bytes())
        if observed['exit']!=0 or Path(observed['stderr']['path']).stat().st_size:
            if (system == 'Linux' and primary is None and isinstance(value, dict)
                    and value.get('state') == 'refused' and value.get('schema') == 2):
                result['error_location'] = value['error_location']
            raise ValueError('encrypted mounted payload source authority refused')
        return value

    def openbsd_mount(path):
        if path != manifest['chain_request']['mountpoint']:
            raise ValueError('OpenBSD payload mount authority requires the original fixture mountpoint')
        reboot_options = {'allow_confirmed_reboot': True} if manifest['profile'] == OPENBSD_REBOOT else {}
        return observe(f'openbsd-mount-{sequence + 1}', administrator_mount_source(**reboot_options),
                       {'schema': 1, 'lock': request['lock'], 'path': path})

    def dragonfly_mount(path):
        if path != manifest['chain_request']['mountpoint']:
            raise ValueError('DragonFly payload mount authority requires the original fixture mountpoint')
        reboot_options = {'allow_confirmed_reboot': True} if manifest['profile'] == DRAGONFLY_REBOOT else {}
        program = administrator_dragonfly_mount_source(filesystem=policy.get('inner_filesystem', 'ufs1'), **reboot_options)
        return observe(f'dragonfly-mount-{sequence + 1}', program,
                       {'schema': 1, 'lock': request['lock'], 'transaction': request['transaction'], 'path': path})

    def chain(label):
        value = observe(label, program, request)
        actual,expected=stable_storage_chain(value),stable_storage_chain(manifest['expected_chain'])
        if actual is None or expected is None or json_bytes(actual)!=json_bytes(expected):
            raise ValueError('encrypted mounted payload original source chain changed')
        result['source_'+label]=value
        return value
    probe=None
    if system != 'Linux':
        def compile_query(argv):
            observed=native_probe.native_query(journal,'compile-native-probe',argv,timeout=120,limit=65536)
            return {'exit':observed['exit'],'stderr':Path(observed['stderr']['path']).read_bytes()}
        compiled=compile_mount_probe(journal/'native-build',manifest['compiler'],compile_query)
        atomic_json(journal/'compiled-probe.json',compiled)
        if system == 'OpenBSD':
            probe = NativeMountProbe(compiled, openbsd_mount)
        elif system == 'DragonFly':
            probe = NativeMountProbe(compiled, dragonfly_authority=dragonfly_mount)
        else:
            probe = NativeMountProbe(compiled)
    primary=None
    observed=chain('before')
    mount=observed['mount']
    labels = {linux_mount_type(policy['filesystem']) if system == 'Linux' else policy['filesystem']}
    if policy.get('ufs') == 'ufs2':
        labels = {'fuse', 'fuse.ufs'}
    elif system == 'Linux' and policy['filesystem'] == 'ntfs':
        labels = NTFS_MOUNTS.values()
    elif system == 'NetBSD' and policy.get('inner_filesystem') in CGD_REFUSE_FILESYSTEMS:
        labels = {cgd_mount_names(observed['cgd']['unit'], policy['inner_filesystem'])[1]}
    if (mount['filesystem'] not in labels or mount['readonly'] or mount['root']['uid']!=os.getuid()
            or mount['root']['gid']!=os.getgid() or not mounted_mode_matches(mount, mount['root']['mode'], 0o40700)):
        raise ValueError('encrypted mounted payload root lacks its private writable caller identity')
    with MountGuard(manifest['chain_request']['mountpoint'], mount, os.getuid(), probe=probe) as guard:
        try:
            if sqlite:
                from .mounted_sqlite import run_mounted_sqlite
                result['receipt']=run_mounted_sqlite(guard,manifest['phase'],journal/manifest['phase'],manifest['expected_profile'])
            elif manifest['phase']=='namespace':
                result['receipt']=run_namespace_phase(guard,inputs,'write',journal/'namespace',
                                                      inner_filesystem=policy.get('inner_filesystem'))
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
        from lurker_lab.suites.cases import Case
        result['error_type']=type(error).__name__
        if 'error_location' not in result:
            result['error_location'] = Case.error_location(error)
        if isinstance(error,native_probe.NativeProbeTimeout):result['retained_native_probe']=error.activity
    finally:
        # A phase timeout does not grant permission to signal, close the mount,
        # or restart a child. The parent case keeps this original worker handle.
        for child in native_probe._probe_children:child.wait()
        result['native_children_terminal']=True
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
