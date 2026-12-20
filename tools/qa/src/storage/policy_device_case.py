"""Case-bound requests to the fixed administrator disposable-device program."""

import hashlib
import os
from pathlib import Path
import re

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_device_policy_recipe import linux_device_policy_recipe
from lurker_lab.suites.linux.linux_guard import administrator_python
from lurker_lab.suites.linux.linux_policy_device import POLICY_DEVICE_BASE,administrator_policy_device_source


class PolicyDeviceFailure(ValueError):
    pass


class PolicyDeviceFixture:
    def __init__(self,case,identity,environment,owner):
        if (case.status!='PASS' or case.retained or identity.system!='Linux' or identity.uid!=os.getuid()
                or os.getuid()!=os.geteuid() or os.geteuid()==0
                or json_bytes(case.recipe)!=json_bytes(linux_device_policy_recipe(identity.host_id))
                or case.planned['key']!=case.recipe['key'] or not isinstance(owner,dict)
                or any(owner.get(name)!=getattr(identity,name) for name in ('host_id','uid','boot','machine'))):
            raise ValueError('policy device requires its original Linux login-user recipe and machine lock')
        case.guard()
        self.case,self.identity=case,identity
        self.environment=dict(environment);self.owner=load_json(json_bytes(owner))
        self.transaction=hashlib.sha256((case.plan_sha256+'/'+case.planned['key']).encode()).hexdigest()[:32]
        self.python=administrator_python();self.sequence=0;self.claim=None;self.state=None;self.uncertain=False

    def call(self,action,*,cleanup=False):
        self.case.guard()
        if (action not in {'prepare','verify','retire'} or self.uncertain or self.case.retained
                or self.case.status not in ({'PASS','FAIL'} if cleanup else {'PASS'})
                or (cleanup and action not in {'verify','retire'})
                or (self.claim is None)!=(action=='prepare') or (self.state is not None and self.state['status']!='ready')):
            raise ValueError('policy device cannot replay or change an uncertain operation')
        self.sequence+=1;label='policy-device-'+str(self.sequence)+'-'+action
        request={'schema':1,'lock':self.owner,'transaction':self.transaction,'action':action}
        self.uncertain=True;self.case.cleanup='unknown'
        operation=self.case.cleanup_operation if cleanup else self.case.operation
        result=operation(label,[self.identity.sudo,'-n',self.python,'-I','-S','-B','-c',administrator_policy_device_source()],
                         self.case.work,self.environment,timeout_seconds=60,control_input=json_bytes(request))
        if result['status']!='completed' or result['exit']!=0 or self.case.retained:
            raise PolicyDeviceFailure('policy device administrator request did not complete')
        try:
            with Path(result['log']).open('rb') as stream:raw=stream.read(32769)
            if len(raw)>32768:raise ValueError('policy device observation exceeds its bound')
            value=load_json(raw)
            if (not isinstance(value,dict) or set(value)!={'schema','claim','state'}
                    or type(value['schema']) is not int or value['schema']!=1):
                raise ValueError('policy device observation has unknown fields')
            claim,state=value['claim'],value['state']
            expected={'schema','scope','lock','transaction','image','source','header','sha256','loop','node','writes','new_unit'}
            if (not isinstance(claim,dict) or set(claim)!=expected or type(claim['schema']) is not int or claim['schema']!=1
                    or claim['scope']!='linux-device-refusal' or claim['lock']!=self.owner or claim['transaction']!=self.transaction
                    or claim['image']!=POLICY_DEVICE_BASE+'/'+self.transaction+'/image' or claim['header'] is not None
                    or not isinstance(claim['sha256'],str) or re.fullmatch('[a-f0-9]{64}',claim['sha256']) is None
                    or type(claim['new_unit']) is not bool):
                raise ValueError('policy device observation changed its protected source owner or paths')
            source,loop,node,writes=(claim[name] for name in ('source','loop','node','writes'))
            if (not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
                    or any(type(value) is not int or value<0 for value in source.values()) or not source['device'] or not source['inode']
                    or source['uid']!=self.identity.uid or source['mode']!=0o100600 or source['links']!=1 or source['bytes']!=536870912
                    or not isinstance(loop,dict) or set(loop)!={'schema','system','boot','image','source','loop','device','inode',
                              'offset','size_limit','number','readonly','autoclear','direct_io','bytes','block_device'}
                    or type(loop['schema']) is not int or loop['schema']!=1 or loop['source']!=source or loop['image']!=claim['image']
                    or loop['system']!='Linux' or loop['boot']!=self.owner['boot']
                    or not isinstance(loop.get('loop'),str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',loop['loop']) is None
                    or type(loop.get('number')) is not int or loop['number']!=int(loop['loop'][9:])
                    or loop.get('block_device')!=os.makedev(7,loop['number']) or loop.get('bytes')!=source['bytes']
                    or any(type(loop[name]) is not int for name in ('device','inode','offset','size_limit','number','bytes','block_device'))
                    or loop['device']!=source['device'] or loop['inode']!=source['inode'] or type(loop['direct_io']) is not bool
                    or loop.get('readonly') is not False or loop.get('autoclear') is not False
                    or loop.get('offset')!=0 or loop.get('size_limit')!=0
                    or not isinstance(node,dict) or set(node)!={'device','inode','mode','uid','gid','links','rdevice'}
                    or any(type(value) is not int or value<0 for value in node.values())
                    or not node['device'] or not node['inode'] or node['mode']&0o170000!=0o60000 or node['mode']&0o002
                    or node['uid']!=0 or node['rdevice']!=loop['block_device']
                    or not isinstance(writes,dict) or set(writes)!={'writes','discards','flushes'}
                    or any(not isinstance(writes[name],list) or len(writes[name]) not in lengths
                           or any(type(value) is not int or value<0 for value in writes[name])
                           for name,lengths in (('writes',{4}),('discards',{0,4}),('flushes',{0,2})))):
                raise ValueError('policy device observation lacks its exact private writable whole source')
            if self.claim is not None and json_bytes(claim)!=json_bytes(self.claim):
                raise ValueError('policy device changed its original source, digest, loop, node or write counters')
            if (not isinstance(state,dict) or type(state.get('schema')) is not int or state['schema']!=1
                    or set(state)!=({'schema','status','release','verification'} if action=='retire' else {'schema','status'})
                    or state.get('status')!=('retired' if action=='retire' else 'ready')):
                raise ValueError('policy device state differs from its requested transition')
            if action=='retire':
                released=state['release']
                if (state.get('verification')!={'source_unchanged':True,'node_unchanged':True,'bytes_unchanged':True,'writes_unchanged':True}
                        or any(value is not True for value in state['verification'].values())
                        or not isinstance(released,dict) or set(released)!={'kernel_loops','process_references','observed_processes','descriptor_probes'}
                        or any(type(value) is not int or value<0 for value in released.values()) or released['observed_processes']<=0
                        or released['kernel_loops']!=0 or released['process_references']!=0):
                    raise ValueError('policy device ordinary release is unverified')
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise PolicyDeviceFailure('policy device observation does not match its original request') from None
        self.claim,self.state=load_json(json_bytes(claim)),load_json(json_bytes(state));self.uncertain=False
        self.case.add_evidence(label+'-observation',value)
        return value
