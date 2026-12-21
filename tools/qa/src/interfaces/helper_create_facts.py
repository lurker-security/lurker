"""Admit only original metadata from the fixed helper-create observer."""

import re

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.storage.storage_create_authority import create_absence_matches
from lurker_lab.suites.storage.storage_helper_input import validate_helper_admission


def failed_create_source(result):
    """Return the observed source only after the helper reported failure and closed."""
    try:
        response = result['response']
        observer = result['helper_create_lifetime']
        retired = observer['retirement']
        if (result['status'] == 'completed' and result['exit'] == 0
                and result['retained'] is False and result['protocol_valid'] is True
                and response['response_valid'] is True and response['ok'] is False
                and response['error_absent'] is False and response['credential_exposed'] is False
                and observer['valid'] is True and observer['resources_unproven'] is False
                and retired['invocation_policy_proven'] is True and isinstance(retired['source'], dict)):
            return retired['source']
    except (KeyError, TypeError):
        pass
    return None


def helper_process_record(value,owner,namespaces,uid):
    fields={'schema','system','birth_authority','boot','pid','state','ppid','process_group','session',
            'start_ticks','uids','gids','namespaces'}
    return (isinstance(value,dict) and set(value)==fields and type(value['schema']) is int and value['schema']==1
        and value['system']=='Linux' and value['birth_authority']=='proc-start-ticks' and value['boot']==owner['boot']
        and value['state'] in {'R','S','D','T','t','K','W','P','I'}
        and all(type(value[name]) is int and (0 if name=='ppid' else 1)<=value[name]<=2**64-1
                for name in ('pid','ppid','process_group','session','start_ticks'))
        and all(isinstance(value[name],list) and len(value[name])==4
                and all(type(item) is int and 0<=item<=4294967295 for item in value[name]) for name in ('uids','gids'))
        and (value['uids']==[uid]*4 if uid is not None else value['uids'] in
             ([0]*4,[owner['uid']]*4,[owner['uid'],0,0,0]))
        and isinstance(value['namespaces'],dict) and set(value['namespaces'])=={'mnt','pid','net','user'}
        and all(isinstance(item,str) and re.fullmatch(re.escape(name)+r':\[[1-9][0-9]*\]',item)
                for name,item in value['namespaces'].items()) and value['namespaces']==namespaces)


def same_helper_process(left,right):
    return json_bytes({k:v for k,v in left.items() if k!='state'})==json_bytes({k:v for k,v in right.items() if k!='state'})


def helper_create_ready_valid(value,context,guardian,launcher,deadline):
    try:
        owner=validate_helper_admission(context)['lock'];namespaces=guardian['namespaces']
        return (isinstance(value,dict) and set(value)=={'schema','state','scope','observer','guardian','launcher','deadline'}
            and type(value['schema']) is int and value['schema']==1 and value['state']=='ready'
            and value['scope']=='helper-create-observer-ready' and value['deadline']==deadline
            and helper_process_record(guardian,owner,namespaces,owner['uid'])
            and helper_process_record(launcher,owner,namespaces,owner['uid']) and launcher['ppid']==guardian['pid']
            and json_bytes(value['guardian'])==json_bytes(guardian) and json_bytes(value['launcher'])==json_bytes(launcher)
            and helper_process_record(value['observer'],owner,namespaces,0)
            and len({guardian['pid'],launcher['pid'],value['observer']['pid']})==3)
    except (KeyError,TypeError,ValueError,RecursionError):return False


def helper_create_executable(value,paths,sha256=None):
    return (isinstance(value,dict) and set(value)=={'path','sha256','device','inode','bytes','mode','uid','gid'}
        and value['path'] in paths and isinstance(value['sha256'],str) and re.fullmatch('[a-f0-9]{64}',value['sha256'])
        and (sha256 is None or value['sha256']==sha256)
        and all(type(value[name]) is int and value[name]>0 for name in ('device','inode','bytes','mode'))
        and value['bytes']<=512*1024**2 and value['mode']&0o170000==0o100000 and value['mode']&0o111==0o111
        and not value['mode']&0o022 and type(value['uid']) is int and value['uid']==0
        and type(value['gid']) is int and value['gid']==0)


def helper_create_candidate_valid(value,phase,owner,namespaces,launcher,source,sha256,formatter):
    fields={'schema','system','boot','scope','launcher','workflow','crypto','ancestry','helper_executable',
            'crypto_executable','source','source_fds','policy','invocation_policy_proven','format_completion_proven','previous_format_absence'}
    if (not isinstance(value,dict) or set(value)!=fields or type(value['schema']) is not int or value['schema']!=1
            or value['system']!='Linux' or value['boot']!=owner['boot'] or value['scope']!='helper-create-invocation-candidate'
            or value['invocation_policy_proven'] is not True or value['format_completion_proven'] is not False
            or not helper_process_record(value['launcher'],owner,namespaces,owner['uid'])
            or not same_helper_process(value['launcher'],launcher)
            or any(not helper_process_record(value[role],owner,namespaces,0) for role in ('workflow','crypto'))
            or json_bytes(value['source'])!=json_bytes(source)
            or not helper_create_executable(value['helper_executable'],{'/usr/lib/lurker/bin/lurker-helper'},sha256)
            or not helper_create_executable(value['crypto_executable'],{'/usr/sbin/cryptsetup','/usr/bin/cryptsetup','/sbin/cryptsetup','/bin/cryptsetup'})
            or not isinstance(value['source_fds'],list) or len(value['source_fds'])>4096
            or any(type(fd) is not int or not 0<=fd<=1048575 for fd in value['source_fds'])
            or len(set(value['source_fds']))!=len(value['source_fds'])):return False
    ancestry=value['ancestry']
    if (not isinstance(ancestry,list) or not 3<=len(ancestry)<=16
            or any(not helper_process_record(item,owner,namespaces,None) for item in ancestry)
            or len({item['pid'] for item in ancestry})!=len(ancestry)
            or not same_helper_process(ancestry[0],value['crypto']) or not same_helper_process(ancestry[-1],launcher)
            or sum(same_helper_process(item,value['workflow']) for item in ancestry)!=1
            or any(left['ppid']!=right['pid'] for left,right in zip(ancestry,ancestry[1:]))):return False
    if phase=='format':
        expected={'policy':'linux-default-aes-helper-create-v2','phase':'format','type':'luks2','cipher':'aes-xts-plain64',
                  'key_bits':512,'kdf':'argon2id','memory_limit_kib':1048576,'calibration_target_ms':5000,
                  'random_source_option':'urandom','interactive_verification':False,'credential_transport':'stdin-option'}
        if value['previous_format_absence'] is not None:return False
    else:
        expected={'policy':'linux-default-aes-helper-create-v2','phase':'initialize','type':'luks2','readonly':False,
                  'credential_transport':'stdin-option','mapper_name_valid':True}
        if not create_absence_matches(value['previous_format_absence'],formatter):return False
    return json_bytes(value['policy'])==json_bytes(expected)


def helper_create_completed_valid(value,context,ready):
    try:
        context=validate_helper_admission(context);owner=context['lock'];launcher=ready['launcher'];namespaces=launcher['namespaces']
        if (not helper_create_ready_valid(ready,context,ready['guardian'],launcher,ready['deadline'])
                or not isinstance(value,dict) or set(value)!={'schema','state','observation','retained','resources_unproven','pending'}
                or type(value['schema']) is not int or value['schema']!=1 or value['state']!='completed'
                or value['retained'] is not False or value['resources_unproven'] is not False or value['pending']!=[]):return False
        proof=value['observation']
        if (not isinstance(proof,dict) or set(proof)!={'schema','system','scope','boot','observer','caller','processes','source','proofs',
                                                     'witnesses','invocation_policy_proven','create_success_proven'}
                or type(proof['schema']) is not int or proof['schema']!=1 or proof['system']!='Linux'
                or proof['scope']!='helper-create-original-roles-retired' or proof['boot']!=owner['boot']
                or proof['invocation_policy_proven'] is not True or proof['create_success_proven'] is not False
                or not helper_process_record(proof['observer'],owner,namespaces,0)
                or not same_helper_process(proof['observer'],ready['observer'])
                or not create_absence_matches(proof['caller'],launcher)
                or not isinstance(proof['proofs'],dict) or set(proof['proofs'])!={'format','initialize'}
                or not isinstance(proof['processes'],dict) or set(proof['processes'])!={'workflow','format','initialize'}
                or not isinstance(proof['witnesses'],dict) or set(proof['witnesses'])!={'workflow','format','initialize'}):return False
        source=proof['source']
        if (not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
                or any(type(item) is not int or item<0 for item in source.values())
                or not source['device'] or not source['inode'] or source['mode']!=0o100600
                or source['uid']!=0 or source['gid']!=0 or source['links']!=1 or source['bytes']!=536870912):return False
        format,initialize=(proof['proofs'][role] for role in ('format','initialize'))
        for role,candidate in (('format',format),('initialize',initialize)):
            if not helper_create_candidate_valid(candidate,role,owner,namespaces,launcher,source,
                                                  context['helper_sha256'],format.get('crypto')):return False
        if (not same_helper_process(format['workflow'],initialize['workflow'])
                or format['helper_executable']!=initialize['helper_executable']
                or format['crypto_executable']!=initialize['crypto_executable']):return False
        roles={'workflow':format['workflow'],'format':format['crypto'],'initialize':initialize['crypto']}
        if len({*(original['pid'] for original in roles.values()),launcher['pid'],ready['guardian']['pid'],ready['observer']['pid']})!=6:return False
        descriptors=[]
        for role,original in roles.items():
            if not create_absence_matches(proof['processes'][role],original):return False
            witness=proof['witnesses'][role]
            if (not isinstance(witness,dict) or not isinstance(witness.get('observer'),dict)
                    or not helper_process_record(witness['observer'],owner,namespaces,0)
                    or not same_helper_process(witness['observer'],ready['observer'])
                    or type(witness.get('fd')) is not int or not 0<=witness['fd']<=1048575):return False
            expected={'schema':1,'authority':'kernel-pidfd','observer':witness['observer'],'fd':witness['fd'],'pid':original['pid'],
                      'boot':owner['boot'],'original_start_ticks':original['start_ticks'],'expected_uid':0}
            if json_bytes(witness)!=json_bytes(expected):return False
            descriptors.append(witness['fd'])
        return len(set(descriptors))==3
    except (KeyError,TypeError,ValueError,RecursionError,AttributeError):return False
