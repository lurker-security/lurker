"""S04 installed-helper commands, fenced by package, capability and assertion order."""

from copy import deepcopy
import os
from pathlib import Path
import platform
import re

from lurker_lab.suites.cases import action_steps
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.debian_ufs2_recipe import debian_ufs2_recipe
from lurker_lab.suites.interfaces.helper_protocol import capabilities_match, helper_json
from lurker_lab.suites.packages.installed_helper import installed_helper, installed_package_unchanged
from .storage_commands import STORAGE_COMMANDS, storage_helper_request
from .storage_recipe import storage_command_assertions, storage_smoke_recipe
from .storage_cleanup import cleanup_storage_close
from .storage_helper_input import validate_helper_admission
from lurker_lab.suites.interfaces.helper_open_client import validate_helper_open_request
from lurker_lab.suites.interfaces.helper_create_facts import failed_create_source


class HelperStorageFrontend:
    def __init__(self, case, inputs, identity, state, environment, *, owner, creator=None):
        debian_ufs2 = case.recipe.get('id') == 'D02'
        expected=debian_ufs2_recipe() if debian_ufs2 else storage_smoke_recipe(identity.host_id,'S04')
        if (case.status!='PASS' or case.retained or os.geteuid()==0 or os.getuid()!=identity.uid or os.geteuid()!=identity.uid
                or identity.system!=platform.system() or identity.system!=expected['parameters']['profile']['system']
                or case.planned['key']!=expected['key'] or json_bytes(case.recipe)!=json_bytes(expected)
                or not isinstance(owner,dict) or set(owner)!={'schema','token','operation','machine','boot','uid','host_id'}
                or type(owner['schema']) is not int or owner['schema']!=1 or type(owner['uid']) is not int
                or owner['uid']!=identity.uid or owner['host_id']!=identity.host_id
                or owner['machine']!=identity.machine or owner['boot']!=identity.boot
                or not isinstance(owner['token'],str) or re.fullmatch('[a-f0-9]{32}',owner['token']) is None
                or not isinstance(owner['operation'],str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}',owner['operation']) is None
                or debian_ufs2 != (creator is not None)
                or (creator is not None and (creator.case is not case or creator.identity != identity or creator.owner != owner))):
            raise ValueError('helper storage requires its frozen assigned recipe and original machine lock')
        self.case,self.inputs,self.identity,self.environment=case,inputs,identity,dict(environment)
        self.creator = creator
        self.binary = (installed_helper(case, state, installed_cli=creator.binary) if creator is not None
                       else installed_helper(case, state))
        self.owner=load_json(json_bytes(owner));self.helper_admission=None
        if identity.system=='Linux':
            installed=state.get('installed',{});record=installed.get('files',{}).get('usr/lib/lurker/bin/lurker-helper')
            if (self.binary!='/usr/lib/lurker/bin/lurker-helper' or installed.get('layout','linux')!='linux'
                    or not isinstance(record,dict) or record.get('executable') is not True):
                raise ValueError('Linux helper input differs from the fixed installed package executable')
            self.helper_admission=validate_helper_admission({'schema':1,'lock':self.owner,'helper_sha256':record.get('sha256')})
        self.state=state
        self.package_state=deepcopy({name:state.get(name) for name in ('installed','candidate','package_transaction')})
        self.admitted=False;self.next_action=0;self.binding=None;self.last_dispatched=None;self.open_source=None

    def cleanup_close(self,phase):
        return cleanup_storage_close(self,phase,'helper')

    def _expect(self, assertions):
        self.case.guard()
        if self.case.status!='PASS' or self.case.retained:
            raise ValueError('helper storage cannot dispatch after a terminal or retained operation')
        offset=len(self.case.steps)
        if action_steps(self.case.recipe['assertions'][offset:offset+len(assertions)]) != action_steps(assertions):
            raise ValueError('helper storage attempted a command before its required native assertions')

    def capabilities(self):
        from lurker_lab.suites.planning.catalog import assertion
        expected=[assertion('capabilities-completed'),assertion('capabilities-exit',0),
                  assertion('capabilities-json-valid'),assertion('capabilities-match')]
        self._expect(expected)
        if self.admitted:raise ValueError('helper storage capability admission cannot be replayed')
        result=self.case.operation('capabilities',[self.binary,'capabilities'],self.case.work,self.environment,timeout_seconds=30)
        self.case.check('capabilities-completed',result['status']=='completed' and not self.case.retained,
                        argv=result['argv'],exit_value=result['exit'],duration_ms=result['duration_ms'],
                        log=result['published_log'],failure_reason='timeout' if result['status']=='timeout' else 'assertion')
        self.case.check('capabilities-exit',result['exit'])
        with Path(result['log']).open('rb') as stream:value=helper_json(stream.read(65537))
        self.case.check('capabilities-json-valid',value is not None)
        self.case.check('capabilities-match',capabilities_match(value,self.case.recipe['parameters']['capabilities']))
        self.admitted=True
        return value

    def command(self, action, image, mountpoint, passphrase=None, *, source=None):
        if not self.admitted or self.next_action>=len(STORAGE_COMMANDS) or action!=STORAGE_COMMANDS[self.next_action]:
            raise ValueError('helper storage command changed its admitted lifecycle order')
        if action == 'create' and self.creator is not None:
            if source is not None:
                raise ValueError('D02 creation requires its new storage source')
            self.binding = (image, mountpoint)
            self.last_dispatched = action
            result = self.creator.command(action, image, mountpoint, passphrase)
            self.next_action += 1
            return result
        self._expect(storage_command_assertions('helper',action))
        request=storage_helper_request(self.identity.host_id,action,image,mountpoint,passphrase)
        observer={}
        if self.helper_admission is not None:
            if action=='create':observer={'helper_create':{'schema':1,'image':image}}
            elif action.startswith('open-'):
                opening=validate_helper_open_request(request,{'schema':1,'image':image,'source':source,
                    'phase':('write','append','verify').index(action[5:])},self.helper_admission)
                if self.open_source is not None and json_bytes(self.open_source)!=json_bytes(opening['source']):
                    raise ValueError('helper reopen changed its original bound source')
                self.open_source=opening['source'];observer={'helper_open':opening}
        paths=(image,mountpoint)
        if self.binding is not None and self.binding!=paths:raise ValueError('helper storage changed its original fixture paths')
        self.binding=paths
        bound={name:self.state.get(name) for name in ('installed','candidate','package_transaction')}==self.package_state
        try:observed=installed_package_unchanged(self.state) if bound else {'bytes_match':False,'admin_owned':False}
        except (OSError,ValueError,KeyError,TypeError):observed={'bytes_match':False,'admin_owned':False}
        self.case.add_evidence(action+'-installed-source',observed)
        self.case.check(action+'-installed-source-match',observed.get('bytes_match') is True and observed.get('admin_owned') is True)
        self.case.cleanup='unknown'
        self.last_dispatched=action
        result=self.case.private_json_operation(action,[self.binary,'run'],self.case.work,self.environment,self.inputs,
                                               request,timeout_seconds=600,
                                               **({'helper_admission':self.helper_admission} if self.helper_admission is not None else {}),
                                               **observer)
        lifecycle='create' if action=='create' else 'open' if action.startswith('open-') else None
        proven=(self.helper_admission is None or lifecycle is None
                or isinstance(result.get('helper_'+lifecycle+'_lifetime'),dict)
                and result['helper_'+lifecycle+'_lifetime'].get('valid') is True)
        self.case.check(action+'-completed',result['status']=='completed' and not self.case.retained and proven,
                        argv=result['argv'],exit_value=result['exit'],duration_ms=result['duration_ms'],
                        log=result['published_log'],failure_reason='timeout' if result['status'] in {'timeout','observer-timeout'} else 'assertion')
        self.case.check(action+'-private-protocol-valid',result['protocol_valid'])
        self.case.check(action+'-exit',result['exit'])
        if action == 'create':
            self.failed_source = failed_create_source(result)
        facts=result['response']
        for suffix,field in (('response-json-valid','response_valid'),('response-ok','ok'),
                             ('response-error-absent','error_absent'),('stderr-empty','stderr_empty')):
            self.case.check(action+'-'+suffix,facts[field])
        self.next_action+=1
        return result
