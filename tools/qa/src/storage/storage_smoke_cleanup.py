"""Retire only the original observed native smoke fixture; never extend its assertions."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import OPERATION as DRAGONFLY_LUKS1_PROFILE
from lurker_lab.suites.linux.linux_metadata_recipe import VERACRYPT_OPERATION
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import OPERATION as NETBSD_CGD_METADATA
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import OPERATION as OPENBSD_SOFTRAID_METADATA
from lurker_lab.common.records import bounded_regular_file, load_json
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from .storage_commands import STORAGE_COMMANDS
from .storage_fixture_case import verify_mounted_source
from .storage_inventory import capture_storage, restored


def run_storage(case, inputs, identity, environment, frontend, fixture, before, actions, *, private=None):
    resources = vars(case).get('resources')
    try:
        if resources and identity.system != 'Darwin':
            resources.run_storage(fixture, frontend, actions)
        else:
            actions(case)
    finally:
        cleanup = (fixture.cleanup(before) if identity.system == 'Darwin' else
                   cleanup_storage_smoke(case, inputs, identity, environment, frontend, fixture, before))
        if private:
            files = {'clean': False}
            if cleanup['clean']:
                files = cleanup_private_trees(case)
            case.add_evidence(private + '-private-cleanup', files)
            if not files['clean'] and case.cleanup == 'clean':
                case.cleanup = 'retained'
                case.retained.append({'kind': private + '-private-files', 'operation': str(case.work), 'reason': 'protocol'})
    case.check('native-inventory-restored', cleanup['inventory_restored'] and not case.retained)
    case.check('cleanup-complete', cleanup['clean'] and (not private or files['clean']))


def completed_command(case, frontend, claim, action):
    """Match a finished command to the original grant, including a lost child reply."""
    root = case.work / action
    if not os.path.lexists(root):
        return False
    intent = load_json(bounded_regular_file(root / 'intent.json', 65536))
    result = load_json(bounded_regular_file(root / 'result.json', 4 * 1024 * 1024))
    argv = frontend.command_argv(action, claim['image'], claim['mountpoint'])
    if frontend.binary_keyfile and not action.startswith('close-'):
        name = 'original.bin' if action == 'create' else 'clone.bin'
        argv = [*argv[:-2], '--key-file', str(case.work / 'payload' / 'keyfiles' / name), *argv[-2:]]
    if (intent.get('managed') is not True or intent['argv'] != argv or intent['cwd'] != str(case.work)
            or result['retained'] is not False or result['terminal_eof'] is not True):
        raise ValueError('The terminal differs from the owned storage command')
    return result['status'] == 'completed' and result['exit'] == 0 and result['protocol_valid'] is True


def reconcile_storage(case, fixture, frontend, *, netbsd_probe=None):
    """Observe a completed transition once. Do not repeat a product command."""
    from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_REFUSE_FILESYSTEMS

    state = fixture.state
    if state['status'] == 'prepared':
        if completed_command(case, frontend, fixture.claim, 'create'):
            fixture.call('bind-source', cleanup=True)
        return
    if state['next_phase'] == 3:
        return
    phase = ('write', 'append', 'verify')[state['next_phase']]
    opened, closed = 'open-' + phase, 'close-' + phase
    if not completed_command(case, frontend, fixture.claim, opened):
        if state['status'] == 'open':
            raise ValueError('Missing original storage open')
        return
    if state['status'] == 'closed':
        fixture.call('observe-' + opened, cleanup=True)
    if os.path.lexists(case.work / closed):
        if not completed_command(case, frontend, fixture.claim, closed):
            raise ValueError('An earlier close did not succeed')
        fixture.call('observe-' + closed, cleanup=True)
        return
    if (fixture.identity.system == 'NetBSD' and fixture.claim.get('filesystem') in CGD_REFUSE_FILESYSTEMS
            and fixture.probe.mount_present(fixture.claim['mountpoint']) is False):
        verify_mounted_source(fixture, detached_program=netbsd_probe or fixture.source_program())
    else:
        with fixture.mount_guard() as guard:
            if guard.check() != fixture.state['current_chain']['mount']:
                raise ValueError('The original storage mount changed')
            verify_mounted_source(fixture)
    frontend.binding = (fixture.claim['image'], fixture.claim['mountpoint'])
    frontend.last_dispatched = opened
    frontend.next_action = STORAGE_COMMANDS.index(closed)


def cleanup_storage_smoke(case,inputs,identity,environment,frontend,fixture,before):
    case.guard()
    if (identity.system not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'} or platform.system()!=identity.system
            or identity.uid!=os.getuid() or os.geteuid()!=os.getuid()
            or os.geteuid()==0 or case.status not in {'PASS','FAIL'}
            or case.recipe.get('operation') not in {'cli-storage','helper-storage','sqlite-profile',
                                                      'linux-ufs1-file','fedora-ufs2-namespace','freebsd-geli-profile',
                                                      'debian-ufs2-helper','linux-ufs2-namespace','linux-luks-metadata','linux-storage-reboot',
                                                      'storage-option-refusal', 'netbsd-storage-reboot', 'openbsd-storage-reboot',
                                                      'dragonfly-storage-reboot',
                                                      NETBSD_CGD_METADATA, VERACRYPT_OPERATION,
                                                      DRAGONFLY_LUKS1_PROFILE, OPENBSD_SOFTRAID_METADATA}
            or case.recipe.get('cleanup')!='release-owned-storage' or getattr(case,'_storage_cleanup_started',False)):
        raise ValueError('storage cleanup requires one original assigned native smoke case')
    case._storage_cleanup_started=True
    transaction=None if fixture is None else fixture.transaction
    case.add_evidence('storage-cleanup-intent',{'schema':1,'transaction':transaction,'ordinary_close_only':True})
    facts={'schema':1,'transaction':transaction,'close_attempted':False,'close_completed':False,
           'retired':False,'inventory_restored':False,'clean':False,'first_failure_preserved':True}
    case.cleanup='unknown'
    try:
        if case.retained or (fixture is not None and fixture.uncertain):
            facts['refusal']='original-operation-retained'
        else:
            unused=fixture is None or (fixture.sequence==0 and fixture.state is None)
            if not unused:
                state=fixture.state
                if state is None:raise ValueError('storage fixture has no certain original state')
                if 'resources' in vars(case) and case.resources.storage is fixture and frontend is not None:
                    reconcile_storage(case, fixture, frontend)
                    state = fixture.state
                if state['status']=='open':
                    if frontend is None:
                        raise ValueError('closed-file cleanup cannot own an open mount')
                    index=state['next_phase']
                    if type(index) is not int or not 0<=index<3:raise ValueError('storage fixture has an unknown open phase')
                    phase=('write','append','verify')[index]
                    facts['close_attempted']=True
                    result=frontend.cleanup_close(phase)
                    good=(result.get('status')=='completed' and result.get('exit')==0 and result.get('retained') is False
                          and result.get('protocol_valid') is True and not case.retained)
                    if case.recipe['parameters']['frontend']=='helper':
                        response=result.get('response',{})
                        good=good and all(response.get(name) is True for name in ('response_valid','ok','error_absent','stderr_empty'))
                    facts['close_completed']=bool(good)
                    if not good:raise ValueError('original ordinary storage cleanup did not complete')
                    fixture.call('observe-close-'+phase,cleanup=True)
                if fixture.state['status'] not in {'prepared','closed'}:
                    raise ValueError('storage cleanup cannot retire an open or uncertain fixture')
                action = 'retire'
                if (identity.system == 'Linux' and case.recipe.get('id') == 'S04'
                        and case.status == 'FAIL' and fixture.state['status'] == 'prepared'
                        and getattr(frontend, 'failed_source', None)
                        and any(Path(fixture.claim['source_parent']).iterdir())):
                    action = 'preserve-stage'
                    fixture.failed_source = frontend.failed_source
                retired = fixture.call(action, cleanup=True)
                facts['retired']=retired['state']['status']=='retired' and not fixture.uncertain and not case.retained
            else:facts['no_fixture_created']=True
            if not case.retained and (unused or facts['retired']):
                _,after=capture_storage(case,inputs,identity,environment,'storage-after',cleanup=True)
                facts['inventory_restored'] = restored(identity.system, before, after, key=case.recipe['key'])
                facts['clean']=facts['inventory_restored'] and (unused or facts['retired'])
    except (OSError,ValueError,KeyError,TypeError,RuntimeError) as error:
        facts['error_type']=type(error).__name__
    case.cleanup='clean' if facts['clean'] else 'retained'
    if not facts['clean']:
        case.retained.append({'kind':'installed-storage-fixture','transaction':transaction,'operation':str(case.work),'reason':'protocol'})
    if 'resources' in vars(case) and 'storage' in case.resources.record:
        case.resources.record['storage']['retired'] = facts['retired']
    case.add_evidence('storage-cleanup',facts)
    return facts
