"""Map supervised encrypted payload actions into the case's fixed assertion prefix."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from .mounted_namespace import NAMESPACE_ACTIONS
from .mounted_payload import payload_actions
from .storage_fixture_case import LinuxStorageFixture
from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from .storage_payload_profile import (DRAGONFLY_CONFIGURED_CLOSE, DRAGONFLY_HAMMER2, DRAGONFLY_REBOOT,
                                      FREEBSD_KEYFILE, FREEBSD_UFS1, LINUX_REBOOT_PROFILES, LINUX_TCRYPT, NETBSD_CONFIGURED_CLOSE,
                                      NETBSD_FFS1, NETBSD_REBOOT, NETBSD_ZFS_REBOOT, OPENBSD_CONFIGURED_CLOSE, OPENBSD_FFS1, OPENBSD_REBOOT,
                                      stable_storage_chain)


def storage_payload_bootstrap():
    return '''import hashlib,runpy,sys
with open(sys.argv[1],'rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
if actual!=sys.argv[2]:raise SystemExit(64)
sys.path.insert(0,sys.argv[1]);sys.argv=['storage-payload-worker',*sys.argv[3:]]
runpy.run_module('lurker_lab.suites.storage.storage_payload_worker',run_name='__main__')
'''


def stopped_before_payload(value, operation, phase, chain, uid):
    """Recognize a failed mount check before the worker starts any workload."""
    return (operation['status'] == 'completed' and operation['exit'] == 1 and operation['retained'] is False
            and value['schema'] == 1 and value['scope'] == 'encrypted-mounted-payload'
            and value['status'] == 'FAIL' and value['phase'] == phase and value['product_qualification'] is False
            and value['native_children_terminal'] is True and value['pid'] == operation['process']['pid']
            and value['uid'] == uid and value['receipt'] is None and value.get('error_type') == 'ValueError'
            and not {'source_after', 'source_after_error_type', 'retained_native_probe'} & value.keys()
            and chain.get('system') in {'FreeBSD', 'NetBSD', 'OpenBSD', 'DragonFly'}
            and json_bytes(value.get('source_before')) == json_bytes(chain))


def storage_payload_case(case,inputs,fixture,input_directory,phase,*,expected_profile=None):
    case.guard()
    sqlite=case.recipe.get('id')=='R01'
    if (sqlite and (phase=='namespace' or input_directory is not None)
            or not sqlite and expected_profile is not None):
        raise ValueError('encrypted workload differs from its frozen case inputs')
    if (not isinstance(fixture,(LinuxStorageFixture,FreeBSDStorageFixture,NetBSDStorageFixture,OpenBSDStorageFixture,DragonFlyStorageFixture))
            or fixture.case is not case or phase not in {'write','namespace','append','verify'}
            or case.status!='PASS' or case.retained or fixture.uncertain or fixture.state is None
            or fixture.state['status']!='open' or os.geteuid()==0 or os.getuid()!=fixture.identity.uid):
        raise ValueError('encrypted payload case requires its original admitted login-user fixture')
    if sqlite:
        from .mounted_sqlite import sqlite_mount_actions
        from .sqlite_profile import sqlite_profile_actions
        actions=sqlite_mount_actions(phase)
    else:actions=NAMESPACE_ACTIONS if phase=='namespace' else payload_actions(phase)
    prefix='namespace-' if phase=='namespace' else 'payload-'+phase+'-'
    check_worker_exit = phase == 'namespace' and (case.recipe.get('id') in {'D04', 'L05'}
                                                  or case.recipe.get('operation') == 'linux-ufs2-namespace')
    identifiers=[prefix+name for name in actions]
    if check_worker_exit:
        identifiers.append('namespace-worker-exit')
    identifiers.append(prefix+'source-chain-stable')
    offset=len(case.steps)
    if [step['id'] for step in case.recipe['assertions'][offset:offset+len(identifiers)]]!=identifiers:
        raise ValueError('encrypted payload case cannot run before its frozen native assertion prefix')
    route=getattr(fixture,'filesystem_route',None)
    chain = fixture.state['current_chain']
    owner = fixture.owner
    if isinstance(fixture, NetBSDStorageFixture):
        profile = 'installed-netbsd-sqlite-v1' if sqlite else 'installed-netbsd-storage-v1'
        if fixture.allow_reboot:
            profile = NETBSD_ZFS_REBOOT if fixture.filesystem == 'zfs' else NETBSD_REBOOT
        elif fixture.configured_close:
            profile = NETBSD_CONFIGURED_CLOSE
        elif fixture.filesystem == 'ufs1':
            profile = NETBSD_FFS1
        elif fixture.filesystem in CGD_DISKLABEL_MOUNTS:
            profile = f'installed-netbsd-{fixture.filesystem}-v1'
        native = {'transaction': fixture.transaction}
    elif isinstance(fixture, OpenBSDStorageFixture):
        profile = 'installed-openbsd-sqlite-v1' if sqlite else 'installed-openbsd-storage-v1'
        if fixture.allow_reboot:
            profile = OPENBSD_REBOOT
        elif fixture.configured_close:
            profile = OPENBSD_CONFIGURED_CLOSE
        elif fixture.claim.get('filesystem') == 'ufs1':
            profile = OPENBSD_FFS1
        elif fixture.filesystem in OPENBSD_EXCHANGE_TOOLS:
            profile = f'installed-openbsd-{fixture.filesystem}-v1'
        native = {'transaction': fixture.transaction}
    elif isinstance(fixture, DragonFlyStorageFixture):
        profile = 'installed-dragonfly-sqlite-v1' if sqlite else 'installed-dragonfly-storage-v1'
        if fixture.allow_reboot:
            profile = DRAGONFLY_REBOOT
        elif fixture.configured_close:
            profile = DRAGONFLY_CONFIGURED_CLOSE
        elif fixture.filesystem == 'hammer2':
            profile = DRAGONFLY_HAMMER2
        elif fixture.filesystem in DRAGONFLY_ENCRYPTED_FUSE:
            profile = f'installed-dragonfly-{fixture.filesystem}-v1'
        native = {'transaction': fixture.transaction}
    elif isinstance(fixture, FreeBSDStorageFixture):
        profile = 'installed-freebsd-sqlite-v1' if sqlite else 'installed-freebsd-storage-v1'
        if case.recipe.get('id') == 'R08':
            profile = FREEBSD_KEYFILE
        elif fixture.claim.get('filesystem') == 'ufs1':
            profile = FREEBSD_UFS1
        elif fixture.claim.get('filesystem') in FREEBSD_MD_FILESYSTEM_MOUNTS:
            profile = f'installed-freebsd-{fixture.filesystem}-v1'
        native = {'md': chain['md']['unit']}
    else:
        profile = 'installed-linux-sqlite-v1' if sqlite else 'installed-linux-storage-v1'
        native = {'loop': chain['loop']['loop']}
        format_name = fixture.claim.get('luks_format')
        if format_name == 'luks1':
            profile = 'installed-linux-luks1-v1'
        elif format_name == 'tcrypt':
            profile = LINUX_TCRYPT
        if fixture.allow_reboot and owner['boot'] != fixture.identity.boot:
            profile = LINUX_REBOOT_PROFILES[format_name or 'luks2']
            owner = owner | {'boot': fixture.identity.boot}
        if route is not None:
            if not sqlite:
                prefix = f'{format_name}-' if format_name in ('luks1', 'tcrypt') else ''
                profile = 'installed-linux-' + prefix + route['type'] + '-v1'
            native['filesystem'] = route
    request = {'schema': 1, 'lock': owner, 'image': fixture.claim['image'],
               'expected_image': fixture.claim['source'], 'mountpoint': fixture.claim['mountpoint'],
               'expected_mount': chain['mount'], **native}
    manifest={'schema':1,'profile':profile,'transaction':fixture.transaction,'phase':phase,
              'uid':fixture.identity.uid,'gid':os.getgid(),'sudo':fixture.identity.sudo,
              'journal':str(case.work/('mounted-'+phase)),'chain_request':request,'expected_chain':chain}
    if sqlite:manifest['expected_profile']=expected_profile
    else:manifest['inputs']=str(input_directory)
    if not isinstance(fixture, LinuxStorageFixture):
        manifest['compiler'] = inputs.tools['cc']
    manifest_path=case.work/('mounted-'+phase+'-manifest.json')
    descriptor=os.open(manifest_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(descriptor,'wb') as stream:stream.write(json_bytes(manifest));stream.flush();os.fsync(stream.fileno())
    argv=[inputs.tools['python'],'-I','-S','-B','-c',storage_payload_bootstrap(),str(inputs.tools_archive),
          inputs.tools_sha256,str(manifest_path)]
    operation=case.operation('mounted-'+phase+'-worker',argv,case.work,fixture.environment,timeout_seconds=600)
    if operation['status']!='completed' or case.retained:
        case.check(identifiers[0],False,argv=operation['argv'],exit_value=operation['exit'],
                   duration_ms=operation['duration_ms'],log=operation['published_log'],failure_reason='timeout')
    value=None;receipt=None;claim=None
    try:
        with Path(operation['log']).open('rb') as stream:packet=stream.read(1024*1024+1)
        if len(packet)>1024*1024:raise ValueError('encrypted worker output exceeds its bound')
        value=load_json(packet)
        required={'schema','scope','status','product_qualification','pid','uid','gid','groups','receipt',
                  'native_children_terminal','profile','phase'}
        optional={'source_before','source_after','source_after_error_type','error_type','error_location','retained_native_probe'}
        if (not isinstance(value,dict) or not required<=set(value)<=required|optional
                or type(value['schema']) is not int or value['schema']!=1 or value['scope']!='encrypted-mounted-payload'
                or value['profile']!=profile or value['phase']!=phase
                or value['product_qualification'] is not False or value['native_children_terminal'] is not True
                or type(value['pid']) is not int or value['pid']!=operation['process']['pid']
                or type(value['uid']) is not int or value['uid']!=fixture.identity.uid
                or type(value['gid']) is not int or value['gid']!=os.getgid() or value['groups']!=os.getgroups()
                or value['status'] not in {'PASS','FAIL'}):
            raise ValueError('encrypted worker facts differ from the original supervised process')
        receipt=value['receipt']
        if (receipt is None and stopped_before_payload(value, operation, phase, chain, fixture.identity.uid)
                and not os.path.lexists(Path(manifest['journal']) / phase)):
            case.add_evidence('mounted-' + phase + '-observation', value)
            case.check(identifiers[0], False, argv=operation['argv'], exit_value=operation['exit'],
                       duration_ms=operation['duration_ms'], log=operation['published_log'])
        if (not isinstance(receipt,dict) or receipt.get('phase')!=phase or receipt.get('status') not in {'PASS','FAIL'}
                or receipt.get('uid')!=value['uid'] or receipt.get('gid')!=value['gid']
                or json_bytes(receipt.get('mount'))!=json_bytes(chain['mount']) or not isinstance(receipt.get('actions'),list)):
            raise ValueError('encrypted worker receipt differs from the admitted mount and caller')
        entries=receipt['actions']
        if (not entries or len(entries)>len(actions) or [entry.get('id') for entry in entries]!=list(actions[:len(entries)])
                or any(entry.get('status')!='PASS' for entry in entries[:-1])
                or entries[-1].get('status') not in {'PASS','FAIL'}
                or (receipt['status']=='PASS' and (len(entries)!=len(actions) or entries[-1]['status']!='PASS' or receipt.get('first_failure') is not None))
                or (receipt['status']=='FAIL' and (entries[-1]['status']!='FAIL' or receipt.get('first_failure')!=entries[-1]['id']))):
            raise ValueError('encrypted worker action prefix differs from the frozen phase')
        claim_path=Path(manifest['journal'])/phase/'claim.json'
        with claim_path.open('rb') as stream:claim_packet=stream.read(32769)
        if len(claim_packet)>32768:raise ValueError('encrypted worker claim exceeds its bound')
        claim=load_json(claim_packet)
        if sqlite:
            if json_bytes(claim.get('expected_profile'))!=json_bytes(expected_profile):
                raise ValueError('encrypted SQLite worker changed its original file identity input')
            if receipt['status']=='PASS':
                bound=receipt.get('profile_identity');sql=receipt.get('sql')
                if (not isinstance(bound,dict) or set(bound)!={'database','directory'}
                        or not isinstance(sql,dict) or type(sql.get('schema')) is not int or sql['schema']!=1
                        or sql.get('scope')!='sqlite-profile-workload'
                        or sql.get('phase')!=phase or sql.get('status')!='PASS'
                        or sql.get('product_qualification') is not False or sql.get('connection_closed') is not True
                        or sql.get('first_failure') is not None
                        or sql.get('shutdown') is not None or sql.get('journal_error_type') is not None
                        or expected_profile is not None and json_bytes(bound)!=json_bytes(expected_profile)):
                    raise ValueError('encrypted SQLite phase lacks its original closed application profile')
                sql_entries=[entry|{'id':entry['id'][4:]} for entry in entries if entry['id'].startswith('sql-')]
                if (json_bytes(sql_entries)!=json_bytes(sql.get('actions'))
                        or [entry['id'] for entry in sql_entries]!=list(sqlite_profile_actions(phase))):
                    raise ValueError('encrypted SQLite assertions differ from the original SQL action receipt')
                for role,fields in (('database',{'inode','uid','gid','mode','links'}),('directory',{'inode','uid','gid','mode'})):
                    entry=bound[role]
                    if (not isinstance(entry,dict) or set(entry)!=fields or any(type(v) is not int for v in entry.values())
                            or not 0<entry['inode']<2**64 or entry['uid']!=fixture.identity.uid or entry['gid']!=os.getgid()
                            or entry['mode']!=(0o100600 if role=='database' else 0o40700)
                            or role=='database' and entry['links']!=1):
                        raise ValueError('encrypted SQLite phase has invalid native profile inode metadata')
        if (hashlib.sha256(json_bytes(claim)).hexdigest()!=receipt.get('claim_sha256')
                or claim.get('pid')!=value['pid'] or claim.get('uid')!=value['uid'] or claim.get('gid')!=value['gid']
                or claim.get('phase')!=phase or claim.get('actions')!=list(actions)
                or json_bytes(claim.get('mount'))!=json_bytes(chain['mount']) or claim.get('signature_tz')!='UTC'
                or operation['process'].get('signature_tz')!='UTC' or claim.get('signature')!=operation['process'].get('signature')
                or not isinstance(claim.get('signature'),str) or not 1<=len(claim['signature'])<=128):
            raise ValueError('encrypted worker receipt does not bind its original process claim')
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        case.add_evidence('mounted-'+phase+'-protocol',{'valid':False,'original_pid':operation['process']['pid']})
        case.cleanup='unknown'
        case.retained.append({'kind':'storage-payload-protocol','operation':str(case.work/('mounted-'+phase+'-worker')),'reason':'protocol'})
        case.check(identifiers[0],False,argv=operation['argv'],exit_value=operation['exit'],log=operation['published_log'])
    case.add_evidence('mounted-'+phase+'-observation',value)
    case.add_evidence('mounted-'+phase+'-claim',claim)
    for entry,identifier in zip(receipt['actions'],identifiers):case.check(identifier,entry['status']=='PASS')
    if check_worker_exit:
        case.check('namespace-worker-exit',operation['exit'],argv=operation['argv'],exit_value=operation['exit'],
                   duration_ms=operation['duration_ms'],log=operation['published_log'])
    stable=stable_storage_chain
    expected=json_bytes(stable(chain))
    matched=(stable(chain) is not None and value['status']=='PASS' and operation['exit']==0 and value.get('source_after_error_type') is None
             and 'retained_native_probe' not in value
             and json_bytes(stable(value.get('source_before')))==expected
             and json_bytes(stable(value.get('source_after')))==expected
             and fixture.state['status']=='open' and json_bytes(stable(fixture.state['current_chain']))==expected)
    case.check(identifiers[-1],matched,argv=operation['argv'],exit_value=operation['exit'],
               duration_ms=operation['duration_ms'],log=operation['published_log'])
    return value
