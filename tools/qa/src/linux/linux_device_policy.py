"""Require installed login-user creation to refuse an owned block device unchanged."""

import os
from pathlib import Path
import platform
import secrets

from lurker_lab.common.records import atomic_bytes,json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.file_crypto.file_objects import object_snapshot
from lurker_lab.suites.packages.installed import installed_candidate,private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_create_policy import SENTINEL,no_private_sessions
from .linux_device_policy_recipe import linux_device_policy_recipe
from lurker_lab.suites.storage.policy_device_case import PolicyDeviceFixture
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage


def linux_device_policy(case,inputs,identity,state,owner):
    expected=linux_device_policy_recipe(identity.host_id)
    if (platform.system()!='Linux' or identity.system!='Linux' or os.getuid()!=identity.uid
            or os.getuid()!=os.geteuid() or os.geteuid()==0 or case.status!='PASS' or case.retained
            or json_bytes(case.recipe)!=json_bytes(expected) or case.planned['key']!=expected['key']):
        raise ValueError('L08 device refusal requires its original installed Linux login-user recipe')
    binary=installed_candidate(case,state)
    if not Path('/dev/loop-control').is_char_device():
        case.block('setup',{'capability':'native-loop-control','available':False})
    environment=private_environment(case,inputs)
    _,before=capture_storage(case,inputs,identity,environment,'storage-before')
    if before.get('valid') is not True:case.block('setup',{'capability':'native-storage-inventory'})
    case.check('storage-inventory-readable',True)
    fixture=PolicyDeviceFixture(case,identity,environment,owner)
    payload=case.work/'payload';payload.mkdir(mode=0o700)
    key,sentinel=payload/'key.bin',payload/'sentinel.bin'
    atomic_bytes(key,secrets.token_bytes(32));atomic_bytes(sentinel,SENTINEL)
    original_key,original_sentinel=object_snapshot(key),object_snapshot(sentinel)
    staged=None;ready=released=same=False;clean={'clean':False};case.cleanup='unknown'

    def preserved():
        try:
            return (set(os.listdir(payload))=={'key.bin','sentinel.bin'} and object_snapshot(key)==original_key
                    and object_snapshot(sentinel)==original_sentinel and no_private_sessions(environment['TMPDIR']))
        except (OSError,ValueError):return False

    try:
        try:
            prepared=fixture.call('prepare')
            _,staged=capture_storage(case,inputs,identity,environment,'storage-with-fixture')
        except (OSError,ValueError,KeyError,TypeError):prepared=None
        case.check('device-fixture-ready',prepared is not None and staged is not None and staged.get('valid') is True)
        case.check('private-fixture-ready',original_key.get('valid') is True and original_key.get('mode')==0o100600
                   and original_key.get('links')==1 and original_key.get('bytes')==32 and original_sentinel.get('valid') is True)
        argv=[binary,'create','--unprivileged','--force','--method','veracrypt','--cipher','aes',
              '--key-file',str(key),fixture.claim['loop']['loop']]
        result=case.private_operation('refuse',argv,case.work,environment,inputs,timeout_seconds=30)
        terminal_check(case,'refuse-terminal-protocol',result)
        case.check('refuse-exit',result['exit']);case.check('refuse-diagnostic',result['diagnostics'].get('policy') is True)
        try:verified=fixture.call('verify')
        except (OSError,ValueError,KeyError,TypeError):verified=None
        case.check('device-source-unchanged',verified is not None)
        case.check('device-writes-unchanged',verified is not None)
        case.check('keyfile-unchanged',object_snapshot(key)==original_key)
        case.check('sentinel-unchanged',object_snapshot(sentinel)==original_sentinel)
        case.check('sessions-absent',no_private_sessions(environment['TMPDIR']))
        try:observed=installed_package_unchanged(state)
        except (OSError,ValueError,KeyError,TypeError):observed={'bytes_match':False,'admin_owned':False}
        case.add_evidence('installed-source-final',observed)
        case.check('installed-source-unchanged',observed.get('bytes_match') is True and observed.get('admin_owned') is True)
        ready=True
    finally:
        facts={'device_released':False,'native_inventory_restored':False,'private_fixture_preserved':preserved()}
        if not case.retained and not fixture.uncertain and fixture.claim is not None and staged is not None:
            try:
                _,during=capture_storage(case,inputs,identity,environment,'storage-after-request',cleanup=True)
                facts['prepared_inventory_unchanged']=during.get('valid') is True and during==staged
                if facts['prepared_inventory_unchanged'] and facts['private_fixture_preserved']:
                    fixture.call('verify',cleanup=True)
                    retired=fixture.call('retire',cleanup=True);released=retired['state']['status']=='retired'
                    if released:
                        _,after=capture_storage(case,inputs,identity,environment,'storage-after-release',cleanup=True)
                        same=after.get('valid') is True and after==before
                        if same:clean=cleanup_private_trees(case)
            except (OSError,ValueError,KeyError,TypeError):
                facts['ordinary_cleanup_unverified']=True
        facts.update(device_released=released,native_inventory_restored=same)
        case.cleanup='clean' if released and same and clean['clean'] else 'retained'
        if case.cleanup!='clean':
            case.retained.append({'kind':'linux-device-policy-fixture','operation':str(case.work),
                                  'transaction':fixture.transaction,'reason':'protocol'})
        case.add_evidence('device-policy-cleanup-observation',facts);case.add_evidence('device-policy-cleanup',clean)
    if ready:
        case.check('cleanup-complete',released and same and clean['clean'])
        case.check('device-released',released);case.check('native-inventory-restored',same)
