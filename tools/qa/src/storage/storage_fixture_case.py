"""Native fixture operations for the host executor."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import bounded_regular_file, json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import administrator_python
from lurker_lab.suites.linux.linux_metadata_recipe import OPERATION as LINUX_LUKS_METADATA, VERACRYPT_OPERATION, linux_metadata_recipe
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE,administrator_storage_fixture_source
from lurker_lab.suites.linux.linux_storage_identity import linux_storage_route
from .mounted_identity import MountGuard
from .storage_commands import TCRYPT_BLOCK_FILESYSTEMS
from .storage_recipe import storage_case_recipe
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe


STORAGE_OBSERVATIONS = {'prepare', 'inspect', 'bind-source', 'verify-closed',
                        'observe-open-write', 'observe-close-write', 'observe-open-append',
                        'observe-close-append', 'observe-open-verify', 'observe-close-verify'}


class StorageFixtureFailure(ValueError):
    def __init__(self,result):
        super().__init__('installed storage fixture authority did not complete its fixed observation')
        self.result=result


def verify_mounted_source(fixture, *, detached_program=None):
    """Check the saved image, device chain and filesystem before an executor close."""
    case = fixture.case
    chain = fixture.state['current_chain']
    expected = chain
    if fixture.identity.system == 'FreeBSD':
        from lurker_lab.suites.freebsd.freebsd_storage_identity import administrator_freebsd_storage_source
        program = administrator_freebsd_storage_source(filesystem=fixture.filesystem,
                    credential='keyfile' if fixture.keyfile_lifecycle else 'passphrase')
        request = dict(schema=1, lock=fixture.owner, image=fixture.claim['image'], expected_image=fixture.claim['source'],
                       md=chain['md']['unit'], mountpoint=fixture.claim['mountpoint'], expected_mount=chain['mount'])
    elif fixture.identity.system in {'NetBSD', 'OpenBSD', 'DragonFly'}:
        program = detached_program or fixture.source_program()
        action = 'observe-payload'
        if detached_program:
            if fixture.identity.system != 'NetBSD':
                raise ValueError('A detached CGD check requires NetBSD')
            action = 'observe-detached'
            expected = dict(cgd=chain['cgd'], source=chain['source'], profile=chain['profile'], mount=None)
        request = dict(schema=1, lock=fixture.owner, transaction=fixture.transaction, action=action,
                       expected_mount=chain['mount'], **fixture.request_extra(action))
    else:
        return
    argv = [fixture.identity.sudo, '-n', fixture.python, '-I', '-S', '-B', '-c', program]
    result = case.cleanup_operation('mounted-source', argv, case.work, fixture.environment,
                                    timeout_seconds=120, control_input=json_bytes(request))
    if (result['status'] != 'completed' or result['exit'] != 0 or case.retained
            or load_json(bounded_regular_file(Path(result['log']), 65536)) != expected):
        raise ValueError('The original mounted source changed')


def observe_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') in {'timeout', 'observer-timeout'} else 'assertion')


class StorageFixture:
    dispatch = None
    mount_observations = 0

    def observe_mount_as_administrator(self, path):
        if self.claim is None or path != self.claim['mountpoint']:
            raise ValueError('The mount observer requires the granted mount point')
        if self.dispatch:
            return self.request_observation('mount-fsid')
        name, argv, request = self.mount_command(path)
        self.mount_observations += 1
        label = f'{self.observation_prefix}storage-{name}-fsid-{self.mount_observations}'
        operation = self.case.cleanup_operation if self.case.status == 'FAIL' else self.case.operation
        result = operation(label, argv, self.case.work, self.environment,
                           timeout_seconds=30, control_input=json_bytes(request))
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise StorageFixtureFailure(result)
        return load_json(bounded_regular_file(result['log'], 65536))

    def request_observation(self, action):
        reply = self.dispatch('storage', action)
        self.case.cleanup, self.case.retained = reply['cleanup'], reply['retained']
        self.sequence, self._uncertain = reply['sequence'], reply['uncertain']
        if 'error' in reply:
            raise StorageFixtureFailure(reply['error'])
        return reply['value']

    @property
    def uncertain(self):
        return self._uncertain

    @uncertain.setter
    def uncertain(self, value):
        if self.dispatch and value:
            self.dispatch('storage', 'uncertain')
        self._uncertain = value

    def source_program(self):
        raise NotImplementedError('native fixture source is not selected')

    def request_extra(self, action):
        return {}

    def validate_response(self, action, value):
        pass

    def validate_claim_binding(self, action, claim, state):
        immutable = {key: item for key, item in self.claim.items() if key not in {'source', 'profile'}}
        if any(claim.get(key) != item for key, item in immutable.items()):
            raise ValueError('original fixture claim changed')
        if self.claim['source'] is not None and any(claim.get(key) != self.claim[key] for key in ('source', 'profile')):
            raise ValueError('original fixture source binding changed')

    def call(self,action,*,cleanup=False):
        if self.dispatch:
            if cleanup:
                raise ValueError('Only the executor can release a storage grant')
            value = self.request_observation(action)
            self.claim, self.state = value['claim'], value['state']
            return value
        self.case.guard()
        actions = STORAGE_OBSERVATIONS | {'retire'}
        preserve = (action == 'preserve-stage' and cleanup and self.identity.system == 'Linux'
                    and self.case.recipe['id'] in {'S04', 'S06'} and self.case.status == 'FAIL')
        if preserve:
            actions.add(action)
        if getattr(self, 'allow_reboot', False):
            actions.update({'reboot-ready', 'observe-reboot'})
        resources = vars(self.case).get('resources')
        observing_exit = (resources is not None and resources.storage is self
                          and resources.record['phase'] == 'releasing'
                          and action in {'bind-source', 'observe-open-write', 'observe-open-append', 'observe-open-verify'})
        if (action not in actions or (self.uncertain and action!='inspect') or self.case.retained
                or self.case.status not in ({'PASS','FAIL'} if cleanup else {'PASS'})
                or (cleanup and not preserve and not observing_exit and action not in {
                    'inspect', 'verify-closed', 'observe-close-write', 'observe-close-append', 'observe-close-verify', 'retire'})):
            raise ValueError('installed storage fixture cannot change or replay an uncertain operation')
        if self.state is None and action!='prepare' and not (action=='inspect' and self.sequence>0):
            raise ValueError('installed storage fixture has not been prepared')
        if self.state is not None and action=='prepare':raise ValueError('installed storage fixture preparation cannot repeat')
        self.sequence+=1;label='storage-fixture-'+str(self.sequence)+'-'+action
        request={'schema':1,'lock':self.owner,'transaction':self.transaction,'action':action,**self.request_extra(action)}
        argv=[self.identity.sudo,'-n',self.python,'-I','-S','-B','-c',self.source_program()]
        operation=self.case.cleanup_operation if cleanup else self.case.operation
        was_uncertain=self.uncertain;self.uncertain=True;self.case.cleanup='unknown'
        result=operation(label,argv,self.case.work,self.environment,timeout_seconds=120,control_input=json_bytes(request))
        if result['status']!='completed' or result['exit']!=0 or self.case.retained:
            raise StorageFixtureFailure(result)
        try:
            with Path(result['log']).open('rb') as stream:packet=stream.read(65537)
            if len(packet)>65536:raise ValueError('fixture observation exceeds its bound')
            value=load_json(packet)
            if (not isinstance(value,dict) or set(value)!={'schema','claim','state'}
                    or type(value['schema']) is not int or value['schema']!=1):
                raise ValueError('fixture observation has unknown fields')
            claim,state=value['claim'],value['state'];root=self.base+'/'+self.transaction
            if (not isinstance(claim,dict) or claim.get('scope')!=self.scope or claim.get('lock')!=self.owner
                    or claim.get('transaction')!=self.transaction or claim.get('image')!=root+'/source/image'
                    or claim.get('source_parent')!=root+'/source' or claim.get('mountpoint')!=root+'/mnt'
                    or not isinstance(state,dict) or state.get('status') not in {'prepared','closed','open','retired'}
                    or type(state.get('next_phase')) is not int or not 0<=state['next_phase']<=3):
                raise ValueError('fixture observation changed its original ownership or paths')
            expected_status=('prepared' if action=='prepare' else 'closed' if action in {'bind-source','verify-closed','observe-reboot'} or action.startswith('observe-close-')
                             else 'open' if action.startswith('observe-open-') or action == 'reboot-ready'
                             else 'retired' if action=='retire' or preserve else state['status'])
            if state['status']!=expected_status:raise ValueError('fixture observation differs from its requested transition')
            if self.claim is not None:
                self.validate_claim_binding(action, claim, state)
            self.validate_response(action,value)
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise StorageFixtureFailure(result) from None
        self.claim,self.state=load_json(json_bytes(claim)),load_json(json_bytes(state))
        self.uncertain=was_uncertain if action=='inspect' else False
        if resources is not None:
            resources.storage_session(self)
            if resources.storage is not self or cleanup:
                resources.save(resources.record['phase'])
        self.case.add_evidence(label+'-observation',value)
        return value

    def mount_guard(self):
        if self.uncertain or self.case.retained or self.state is None or self.state['status']!='open':
            raise ValueError('mounted product payload requires its admitted original open fixture')
        chain=self.state['current_chain']
        if chain['source']!=self.claim['source'] or chain.get('profile')!=self.claim['profile']:
            raise ValueError('mounted product payload source binding changed')
        if getattr(self,'probe',None) is not None:
            return MountGuard(self.claim['mountpoint'],chain['mount'],self.identity.uid,probe=self.probe)
        return MountGuard(self.claim['mountpoint'],chain['mount'],self.identity.uid)


class LinuxStorageFixture(StorageFixture):
    def __init__(self,case,inputs,identity,environment,owner,*,ufs2_driver_sha256=None,after_reboot=False):
        identifier=case.recipe.get('id')
        metadata = None
        if case.recipe.get('operation') in {LINUX_LUKS_METADATA, VERACRYPT_OPERATION}:
            parameters = case.recipe['parameters']
            metadata = parameters['metadata_profile']
            expected = linux_metadata_recipe(identity.host_id, **metadata, credential=parameters['credential'],
                                             privilege=case.recipe['privilege'])
        else:
            expected=(desktop_storage_recipe(identity.host_id) if identifier=='S06' else
                      storage_case_recipe(identity.host_id,identifier,
                                          filesystem=case.recipe['parameters'].get('filesystem_option'),
                                          backend=case.recipe['parameters']['profile']['backend'],
                                          credential=case.recipe['parameters']['profile']['credential']))
        if (platform.system()!='Linux' or identity.system!='Linux' or os.geteuid()==0
                or os.getuid()!=os.geteuid() or identity.uid!=os.getuid()
                or case.status!='PASS' or case.retained or json_bytes(case.recipe)!=json_bytes(expected)
                or case.planned['key']!=expected['key'] or not isinstance(owner,dict)
                or owner.get('uid')!=identity.uid or owner.get('host_id')!=identity.host_id
                or owner.get('machine')!=identity.machine or (owner.get('boot')!=identity.boot and identifier!='V10')
                or after_reboot and (identifier!='V10' or owner.get('boot')==identity.boot)):
            raise ValueError('installed storage fixture requires its original assigned Linux case')
        case.guard()
        self.configured_close = identifier == 'R04'
        self.allow_reboot = identifier == 'V10'
        self.metadata_profile = load_json(json_bytes(metadata)) if metadata is not None else None
        backend = ('veracrypt' if expected['operation'] == VERACRYPT_OPERATION
                   else expected['parameters'].get('create_profile', {}).get('backend'))
        self.luks_format = {'luks1': 'luks1', 'veracrypt': 'tcrypt'}.get(backend, 'luks2')
        selected = 'btrfs' if self.metadata_profile is not None else expected['parameters']['profile']['filesystem']
        self.native_filesystem = selected if selected in TCRYPT_BLOCK_FILESYSTEMS else None
        if selected in {'ufs1', 'ufs2'} and self.luks_format == 'tcrypt':
            self.native_filesystem = selected
        if selected=='btrfs':
            if ufs2_driver_sha256 is not None:
                raise ValueError('default Linux storage case cannot select a UFS2 driver')
            self.filesystem_route=None
        elif selected in {'ufs1', 'ufs2', *TCRYPT_BLOCK_FILESYSTEMS}:
            route={'type':selected}
            if selected=='ufs2' or ufs2_driver_sha256 is not None:
                route['driver_sha256']=ufs2_driver_sha256
            self.filesystem_route=linux_storage_route({'filesystem':route},owner,
                                                       allow_ufs=selected in {'ufs1','ufs2'},
                                                       native_filesystem=self.native_filesystem)
        else:
            raise ValueError('installed Linux storage requires a supported frozen filesystem')
        self.case,self.inputs,self.identity=case,inputs,identity
        self.environment=dict(environment);self.owner=load_json(json_bytes(owner))
        self.transaction=hashlib.sha256((case.plan_sha256+'/'+case.planned['key']).encode()).hexdigest()[:32]
        self.python=administrator_python();self.sequence=0;self.claim=None;self.state=None;self.uncertain=False

        self.base,self.scope=STORAGE_FIXTURE_BASE,'installed-storage-fixture'

    def source_program(self):
        kind = self.filesystem_route['type'] if self.filesystem_route else None
        return administrator_storage_fixture_source(allow_ufs=kind in {'ufs1','ufs2'},
                                                    native_filesystem=self.native_filesystem,
                                                    allow_metadata=self.metadata_profile is not None,
                                                    luks_format=self.luks_format, configured_close=self.configured_close,
                                                    allow_reboot=self.allow_reboot)

    def request_extra(self, action):
        if action == 'preserve-stage' and self.case.recipe['id'] == 'S04':
            return {'failed_source': self.failed_source}
        if self.metadata_profile is not None:
            return {'metadata_profile': self.metadata_profile}
        return {} if self.filesystem_route is None else {'filesystem':self.filesystem_route}

    def validate_claim_binding(self, action, claim, state):
        if action == 'observe-reboot' and self.allow_reboot and self.state.get('reboot_filesystems') is not None:
            devices = ('source', 'source_parent_identity', 'mountpoint_identity')
            if (state.get('reboot_filesystems') != self.state['reboot_filesystems']
                    or state.get('reboot_from') != self.state.get('reboot_from')
                    or state.get('reboot_after') != self.identity.boot
                    or state['reboot_after'] == state['reboot_from']
                    or any(type(claim[key].get('device')) is not int or claim[key]['device'] <= 0 for key in devices)):
                raise ValueError('installed Linux storage changed its original reboot or filesystem evidence')
            claim = claim | {key: claim[key] | {'device': self.claim[key]['device']} for key in devices}
        super().validate_claim_binding(action, claim, state)

    def validate_response(self, action, value):
        if (value['claim'].get('filesystem') != self.filesystem_route
                or value['claim'].get('metadata_profile') != self.metadata_profile
                or value['claim'].get('configured_close', False) is not self.configured_close
                or value['claim'].get('reboot', False) is not self.allow_reboot
                or value['claim'].get('luks_format','luks2') != self.luks_format):
            raise ValueError('installed Linux storage fixture changed its assigned filesystem or encryption format')
