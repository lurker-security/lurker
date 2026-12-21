"""Admit only bounded original source-lease metadata from the fixed open observer."""

import os
import re

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from .helper_create_facts import helper_create_executable, helper_create_ready_valid, helper_process_record, same_helper_process
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.suites.storage.storage_create_authority import create_absence_matches
from lurker_lab.suites.storage.storage_helper_input import validate_helper_admission


def validate_helper_open_context(value):
    if (not isinstance(value,dict) or set(value)!={'schema','image','source','phase'}
            or type(value['schema']) is not int or value['schema']!=1 or type(value['phase']) is not int
            or not 0<=value['phase']<3 or not isinstance(value['image'],str)
            or re.fullmatch(re.escape(STORAGE_FIXTURE_BASE)+r'/[a-f0-9]{32}/source/image',value['image']) is None):
        raise ValueError('helper open requires its exact protected image and ordered phase')
    source=value['source']
    if (not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(item) is not int or item<0 for item in source.values()) or not source['device'] or not source['inode']
            or source['mode']!=0o100600 or source['uid']<=0 or source['uid']>4294967295 or source['gid']>4294967295
            or source['links']!=1 or source['bytes']!=536870912):
        raise ValueError('helper open requires its original private source identity')
    return load_json(json_bytes(value))


def helper_open_ready_valid(value,context,guardian,launcher,deadline):
    return (isinstance(value,dict) and value.get('scope')=='helper-open-observer-ready'
        and helper_create_ready_valid(value|{'scope':'helper-create-observer-ready'},context,guardian,launcher,deadline))


def helper_open_peer_valid(value):
    return (isinstance(value,dict) and set(value)=={'schema','socket_inode','peer_inode','cookie','uid','type','state','shutdown'}
        and type(value['schema']) is int and value['schema']==1
        and all(type(value[name]) is int and 1<=value[name]<=4294967295 for name in ('socket_inode','peer_inode'))
        and value['socket_inode']!=value['peer_inode'] and isinstance(value['cookie'],list) and len(value['cookie'])==2
        and all(type(item) is int and 0<=item<=4294967295 for item in value['cookie'])
        and value['cookie'] not in ([0,0],[4294967295,4294967295])
        and type(value['uid']) is int and value['uid']==0 and value['type']=='stream' and value['state']=='established'
        and type(value['shutdown']) is int and value['shutdown']==0)


def helper_open_lease_valid(value,context,opening,launcher):
    owner=context['lock'];namespaces=launcher['namespaces'];source=opening['source']
    fields={'schema','system','boot','image','source','loop','device','inode','offset','size_limit','number',
            'readonly','autoclear','direct_io','bytes','block_device','lease'}
    if (not isinstance(value,dict) or set(value)!=fields or type(value['schema']) is not int or value['schema']!=1
            or value['system']!='Linux' or value['boot']!=owner['boot'] or value['image']!=opening['image']
            or json_bytes(value['source'])!=json_bytes(source) or source['uid']!=owner['uid']
            or not isinstance(value['loop'],str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',value['loop']) is None
            or type(value['number']) is not int or value['number']!=int(value['loop'][9:])
            or any(type(value[name]) is not int or value[name]!=source[name] for name in ('device','inode','bytes'))
            or any(type(value[name]) is not int or value[name]!=0 for name in ('offset','size_limit'))
            or type(value['block_device']) is not int or value['block_device']!=os.makedev(7,value['number'])
            or value['readonly'] is not False or value['autoclear'] is not True or type(value['direct_io']) is not bool):return False
    lease=value['lease']
    if (not isinstance(lease,dict) or set(lease)!={'schema','system','boot','source','loop','client','helper','source_fds',
                'loop_fds','control','launcher','executable','ancestry','endpoint','watcher'}
            or type(lease['schema']) is not int or lease['schema']!=1 or lease['system']!='Linux' or lease['boot']!=owner['boot']
            or json_bytes(lease['source'])!=json_bytes(source)
            or json_bytes(lease['loop'])!=json_bytes({key:item for key,item in value.items() if key!='lease'})
            or lease['watcher'] is not None or not helper_process_record(lease['launcher'],owner,namespaces,owner['uid'])
            or not same_helper_process(lease['launcher'],launcher)
            or any(not helper_process_record(lease[role],owner,namespaces,0) for role in ('client','helper'))
            or lease['helper']['ppid']!=lease['client']['pid'] or lease['helper']['pid']==lease['client']['pid']
            or not helper_create_executable(lease['executable'],{'/usr/lib/lurker/bin/lurker-helper'},context['helper_sha256'])):return False
    chain=lease['ancestry']
    if (not isinstance(chain,list) or not 2<=len(chain)<=16
            or any(not helper_process_record(item,owner,namespaces,None) for item in chain)
            or len({item['pid'] for item in chain})!=len(chain) or not same_helper_process(chain[0],lease['client'])
            or not same_helper_process(chain[-1],launcher)
            or any(left['ppid']!=right['pid'] for left,right in zip(chain,chain[1:]))):return False
    for name in ('source_fds','loop_fds'):
        fds=lease[name]
        if (not isinstance(fds,list) or not 1<=len(fds)<=4096 or len(set(fds))!=len(fds)
                or any(type(fd) is not int or not 0<=fd<=1048575 for fd in fds)):return False
    control=lease['control'];endpoint=lease['endpoint']
    if (not isinstance(control,dict) or set(control)!={'client_fd','helper_fd','client','helper'}
            or any(type(control[name]) is not int or not 0<=control[name]<=1048575 for name in ('client_fd','helper_fd'))
            or any(not helper_open_peer_valid(control[name]) for name in ('client','helper'))
            or control['client']['peer_inode']!=control['helper']['socket_inode']
            or control['helper']['peer_inode']!=control['client']['socket_inode']
            or control['helper_fd'] in lease['source_fds']+lease['loop_fds']
            or set(lease['source_fds'])&set(lease['loop_fds'])
            or not isinstance(endpoint,dict) or set(endpoint)!={'path','parent_device','parent_inode','socket_device','socket_inode','uid'}
            or not isinstance(endpoint['path'],str) or re.fullmatch(r'(?:/run/lurker-run/0|/tmp/lurker/0/lurker-run)/loop-[a-f0-9]{32}/control\.sock',endpoint['path']) is None
            or any(type(endpoint[name]) is not int or endpoint[name]<=0 for name in ('parent_device','parent_inode','socket_device','socket_inode'))
            or type(endpoint['uid']) is not int or endpoint['uid']!=0):return False
    return True


def helper_open_completed_valid(value,context,opening,ready):
    try:
        context=validate_helper_admission(context);opening=validate_helper_open_context(opening)
        owner=context['lock'];launcher=ready['launcher'];namespaces=launcher['namespaces']
        if (not helper_open_ready_valid(ready,context,ready['guardian'],launcher,ready['deadline'])
                or not isinstance(value,dict) or set(value)!={'schema','state','observation','retained','resources_unproven','pending'}
                or type(value['schema']) is not int or value['schema']!=1 or value['state']!='completed'
                or value['retained'] is not False or value['resources_unproven'] is not False or value['pending']!=[]):return False
        proof=value['observation']
        if (not isinstance(proof,dict) or set(proof)!={'schema','system','scope','boot','observer','caller','processes','source','phase',
                'proof','witnesses','source_lease_proven','mounted_source_proven'}
                or type(proof['schema']) is not int or proof['schema']!=1 or proof['system']!='Linux'
                or proof['scope']!='helper-open-original-roles-retired' or proof['boot']!=owner['boot']
                or type(proof['phase']) is not int or proof['phase']!=opening['phase']
                or json_bytes(proof['source'])!=json_bytes(opening['source'])
                or proof['source_lease_proven'] is not True or proof['mounted_source_proven'] is not False
                or not helper_process_record(proof['observer'],owner,namespaces,0)
                or not same_helper_process(proof['observer'],ready['observer']) or not create_absence_matches(proof['caller'],launcher)
                or not helper_open_lease_valid(proof['proof'],context,opening,launcher)
                or not isinstance(proof['processes'],dict) or set(proof['processes'])!={'workflow','lease'}
                or not isinstance(proof['witnesses'],dict) or set(proof['witnesses'])!={'workflow','lease'}):return False
        roles={'workflow':proof['proof']['lease']['client'],'lease':proof['proof']['lease']['helper']}
        if len({*(original['pid'] for original in roles.values()),launcher['pid'],ready['guardian']['pid'],ready['observer']['pid']})!=5:return False
        descriptors=[]
        for role,original in roles.items():
            if not create_absence_matches(proof['processes'][role],original):return False
            witness=proof['witnesses'][role]
            if (not isinstance(witness,dict) or not helper_process_record(witness.get('observer'),owner,namespaces,0)
                    or not same_helper_process(witness['observer'],ready['observer'])
                    or type(witness.get('fd')) is not int or not 0<=witness['fd']<=1048575):return False
            expected={'schema':1,'authority':'kernel-pidfd','observer':witness['observer'],'fd':witness['fd'],'pid':original['pid'],
                'boot':owner['boot'],'original_start_ticks':original['start_ticks'],'expected_uid':0}
            if json_bytes(witness)!=json_bytes(expected):return False
            descriptors.append(witness['fd'])
        return len(set(descriptors))==2
    except (KeyError,TypeError,ValueError,RecursionError,AttributeError,OverflowError):return False
