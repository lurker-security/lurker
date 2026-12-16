"""Retire only the original observed native smoke fixture; never extend its assertions."""

import os
import platform

from lurker_lab.suites.freebsd.freebsd_state import storage_restored as freebsd_storage_restored
from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import OPERATION as DRAGONFLY_LUKS1_PROFILE
from lurker_lab.suites.linux.linux_metadata_recipe import VERACRYPT_OPERATION
from lurker_lab.suites.linux.linux_state import storage_restored as linux_storage_restored
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import OPERATION as NETBSD_CGD_METADATA
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import OPERATION as OPENBSD_SOFTRAID_METADATA
from .storage_inventory import capture_storage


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
                retired=fixture.call('retire',cleanup=True)
                facts['retired']=retired['state']['status']=='retired' and not fixture.uncertain and not case.retained
            else:facts['no_fixture_created']=True
            if not case.retained and (unused or facts['retired']):
                _,after=capture_storage(case,inputs,identity,environment,'storage-after',cleanup=True)
                if identity.system == 'FreeBSD':
                    facts['inventory_restored'] = freebsd_storage_restored(before, after)
                elif identity.system == 'Linux':
                    facts['inventory_restored'] = linux_storage_restored(before, after)
                else:
                    facts['inventory_restored'] = before.get('valid') is True and after.get('valid') is True and after == before
                facts['clean']=facts['inventory_restored'] and (unused or facts['retired'])
    except (OSError,ValueError,KeyError,TypeError,RuntimeError) as error:
        facts['error_type']=type(error).__name__
    case.cleanup='clean' if facts['clean'] else 'retained'
    if not facts['clean']:
        case.retained.append({'kind':'installed-storage-fixture','transaction':transaction,'operation':str(case.work),'reason':'protocol'})
    case.add_evidence('storage-cleanup',facts)
    return facts
