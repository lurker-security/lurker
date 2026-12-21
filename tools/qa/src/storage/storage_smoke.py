"""Installed native CLI and private-helper storage sequences."""

import os
import platform
import secrets

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_file_lifecycle import observe_bsd_file_lifecycle
from lurker_lab.suites.bsd.bsd_passphrase_refusal import observe_bsd_passphrase_refusal
from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from lurker_lab.suites.linux.debian_ufs2_admission import admit_debian_ufs2
from lurker_lab.suites.directories.directory_credential_recipe import credential_entry_secret
from lurker_lab.suites.dragonfly.dragonfly_credential import observe_credential_refusals
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.dragonfly.dragonfly_luks1_chain import dragonfly_chain_matches
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from lurker_lab.suites.dragonfly.dragonfly_plain_fuse import require_dragonfly_fuse_tools
from lurker_lab.suites.linux.fedora_ufs2_admission import admit_fedora_ufs2
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_block_file_recipe import require_apfs_formatter, require_exfat_formatter, require_hammer2_formatter
from lurker_lab.suites.linux.linux_btrfs_features import (observe_apfs_features, observe_btrfs_features, observe_exfat_features, observe_ext4_features, observe_hammer2_features,
                                   observe_ntfs_features, observe_ufs1_features, observe_ufs2_features, observe_xfs_features,
                                   observe_zfs_features)
from lurker_lab.suites.linux.linux_hammer2_identity import hammer2_mount_matches
from lurker_lab.suites.linux.linux_zfs_identity import require_zfs_tools
from .storage_duplicate import observe_file_duplicate_opens
from lurker_lab.suites.linux.linux_guard import root_path as linux_root_path
from .storage_keyfile_regression import observe_changed_keyfile, prepare_binary_keyfiles
from lurker_lab.suites.linux.linux_force import refuse_open_replacement, replace_closed_image
from lurker_lab.suites.linux.linux_luks_refusal import observe_wrong_luks_passphrase
from lurker_lab.common.mount_paths import mount_root_metadata,open_mount_directory
from .mounted_identity import mounted_mode_matches
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS, CGD_REFUSE_FILESYSTEMS, require_netbsd_cgd_tools
from lurker_lab.suites.netbsd.netbsd_guard import root_path as netbsd_root_path
from lurker_lab.suites.openbsd.openbsd_crypto_chain import openbsd_chain_matches
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.common.openbsd_guard import root_path as openbsd_root_path
from lurker_lab.suites.linux.opensuse_ufs2 import verify_leap_rpm, verify_ufs_drivers
from lurker_lab.suites.linux.opensuse_ufs2_access import unrelated_account, verify_reopened_access
from lurker_lab.suites.packages.pkg_guard import root_path as freebsd_root_path
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from .storage_busy import observe_busy_close
from .storage_case_inputs import prepare_storage_case_inputs, require_sqlite_runtime
from .storage_cli_frontend import CliStorageFrontend
from .storage_fixture_case import LinuxStorageFixture,StorageFixtureFailure
from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
from lurker_lab.suites.freebsd.freebsd_storage_smoke import freebsd_backend_matches, freebsd_chain_matches
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.netbsd.netbsd_recovery_case import netbsd_missing_sidecar
from lurker_lab.suites.netbsd.netbsd_storage_smoke import netbsd_backend_matches, netbsd_chain_matches
from .storage_helper_frontend import HelperStorageFrontend
from .storage_inventory import capture_storage
from .storage_payload_case import storage_payload_case
from .storage_recipe import storage_case_recipe
from .storage_smoke_cleanup import cleanup_storage_smoke
from lurker_lab.suites.linux.linux_ntfs_case import require_native_ntfs
from lurker_lab.suites.linux.linux_ufs_module import admit_corrected_ufs2_driver, admit_writable_ufs1, read_ufs_formatter, read_ufs_module


def storage_leaf_matches(path,expected,uid,gid,*,mode=0o40700):
    descriptor=None
    try:
        descriptor=open_mount_directory(path)
        observed=mount_root_metadata(os.fstat(descriptor))
        with os.scandir(descriptor) as entries:empty=next(entries,None) is None
        return observed==expected and observed['uid']==uid and observed['gid']==gid and observed['mode']==mode and empty
    except (OSError,ValueError):return False
    finally:
        if descriptor is not None:os.close(descriptor)


def storage_original_command_terminal(result):
    if (not isinstance(result,dict) or result.get('status')!='completed' or result.get('exit')!=0
            or result.get('retained') is not False or result.get('protocol_valid') is not True
            or result.get('loop_proof_processes',[])!=[]):return False
    for role in ('process','guardian'):
        identity=result.get(role)
        if (not isinstance(identity,dict) or type(identity.get('pid')) is not int or identity['pid']<=0
                or not isinstance(identity.get('signature'),str) or not identity['signature']
                or identity.get('signature_tz')!='UTC'):return False
    return True


def storage_default_backend_matches(profile,system='Linux',*,luks_format='luks2',credential='passphrase'):
    if system=='FreeBSD':return freebsd_backend_matches(profile, credential=credential)
    if system=='NetBSD':return netbsd_backend_matches(profile)
    if luks_format == 'tcrypt':
        return system == 'Linux' and profile == {'format': 'tcrypt', 'payload_bytes': 512 * 1024**2 - 256 * 1024}
    if (not isinstance(profile,dict) or profile.get('format')!=luks_format
            or profile.get('cipher')!='aes-xts-plain64' or profile.get('key_bits')!=512):
        return False
    if luks_format=='luks1':
        digest = 'sha256' if system == 'DragonFly' else 'sha512'
        return (profile.get('kdf')=='pbkdf2' and profile.get('kdf_hash') == digest
                and profile.get('sector_bytes')==512 and profile.get('keyslots')==1)
    return (luks_format=='luks2' and profile.get('kdf')=='argon2id'
            and profile.get('metadata_copies')==2 and profile.get('metadata_checksums_valid') is True)


def helper_created_source_matches(result,source,uid,gid):
    try:
        observed=result['helper_create_lifetime'];stage=observed['retirement']['source']
        return (observed['valid'] is True and observed['resources_unproven'] is False
                and isinstance(stage,dict) and set(stage)=={'device','inode','mode','uid','gid','links','bytes'}
                and all(type(value) is int and value>=0 for value in stage.values())
                and stage['device']>0 and stage['inode']>0 and stage['uid']==stage['gid']==0
                and stage['mode']==0o100600 and stage['links']==1 and stage['bytes']==536870912
                and json_bytes(source)==json_bytes(stage|{'uid':uid,'gid':gid}))
    except (KeyError,TypeError,ValueError):return False


def helper_opened_source_matches(result,chain,phase):
    try:
        observed=result['helper_open_lifetime'];retirement=observed['retirement'];proof=retirement['proof']
        return (observed['valid'] is True and observed['resources_unproven'] is False
                and type(retirement['phase']) is int and retirement['phase']==('write','append','verify').index(phase)
                and json_bytes(retirement['source'])==json_bytes(chain['source'])
                and retirement['source_lease_proven'] is True and retirement['mounted_source_proven'] is False
                and json_bytes({key:value for key,value in proof.items() if key!='lease'})==json_bytes(chain['loop']))
    except (KeyError,TypeError,ValueError,AttributeError):return False


def storage_open_chain_matches(chain,claim,identity):
    if identity.system=='FreeBSD':return freebsd_chain_matches(chain,claim,identity)
    if identity.system=='NetBSD':return netbsd_chain_matches(chain,claim,identity.boot)
    if identity.system=='OpenBSD':return openbsd_chain_matches(chain,claim,identity.boot)
    if identity.system=='DragonFly':return dragonfly_chain_matches(chain,claim,identity.boot)
    try:
        route=claim.get('filesystem',{'type':'btrfs'})
        kind=route['type'];filesystem=chain[kind];mount=chain['mount'];mapper=chain['mapper']
        if kind=='btrfs':
            matched=mount['filesystem']=='btrfs' and filesystem['device_bytes']==mapper['bytes']
        elif kind in ('ext4', 'xfs', 'exfat', 'hammer2', 'apfs'):
            mounted_device = (hammer2_mount_matches(mount, filesystem) if kind == 'hammer2'
                              else mount['filesystem_device'] == mapper['device'])
            matched = (mount['filesystem'] == kind and mounted_device
                       and filesystem['filesystem'] == kind and filesystem['device'] == mapper['device']
                       and 0 < filesystem['filesystem_bytes'] <= mapper['bytes'])
        elif kind == 'zfs':
            matched = (mount['filesystem'] == kind and mount['source'] == mapper['name']
                       and filesystem['filesystem'] == kind and filesystem['device'] == mapper['device']
                       and filesystem['mount_id'] == mount['mount_id'] and 0 < filesystem['filesystem_bytes'] <= mapper['bytes'])
        elif kind == 'ntfs':
            matched = (mount['filesystem'] in {'ntfs3', 'ntfs'} and mount['filesystem_device'] == mapper['device']
                       and filesystem['filesystem'] == 'ntfs' and filesystem['device'] == mapper['device']
                       and mapper['bytes'] - filesystem['filesystem_bytes'] in {0, filesystem['sector_bytes']})
        elif kind=='ufs1':
            matched=(mount['filesystem']=='ufs' and filesystem['filesystem']=='ufs1'
                     and mount['filesystem_device']==mapper['device'] and filesystem['sector_bytes']==512)
        elif kind=='ufs2':
            matched=(mount['filesystem'] in {'fuse','fuse.ufs'} and filesystem['filesystem']=='ufs2'
                     and filesystem['mount_id']==mount['mount_id'] and filesystem['mapper']==mapper['path']
                     and filesystem['driver']['executable']['sha256']==route['driver_sha256'])
        else:
            return False
        return (chain['system']=='Linux' and chain['boot']==identity.boot and chain['image']==claim['image']
                and chain['source']==claim['source'] and chain['profile']==claim['profile']
                and storage_default_backend_matches(chain['profile'],luks_format=claim.get('luks_format','luks2')) and matched
                and mount['mountpoint']==claim['mountpoint'] and mapper['loop']==chain['loop']['loop']
                and chain['loop']['autoclear'] is True and chain['loop']['readonly'] is False
                and chain['mapper']['readonly'] is False and chain['mapper']['target']['target']=='crypt'
                and chain['mapper']['target']['status_payload_empty'] is True
                and mapper['target']['length_sectors']*512==mapper['bytes']==chain['profile']['payload_bytes'])
    except (KeyError,TypeError):return False


def storage_resources_released(observation, system):
    resources = {'Linux': ('kernel_loops',), 'FreeBSD': ('kernel_mds',),
                 'NetBSD': ('kernel_vnodes', 'kernel_cgd'), 'OpenBSD': ('kernel_vnodes', 'kernel_softraid'),
                 'DragonFly': ('kernel_vnodes', 'kernel_mappers')}[system]
    return observation['status'] == 'closed' and all(
        observation['release'][name] == 0 for name in (*resources, 'process_references'))


def installed_storage_smoke(case,inputs,identity,state,archive,owner):
    """Run the frozen lifecycle through its installed frontend and native observations."""
    case.guard();expected=storage_case_recipe(identity.host_id,case.recipe.get('id'),
                                             filesystem=case.recipe['parameters'].get('filesystem_option'),
                                             backend=case.recipe['parameters']['profile']['backend'],
                                             credential=case.recipe['parameters']['profile']['credential'])
    if (os.geteuid()==0 or os.getuid()!=os.geteuid() or identity.uid!=os.getuid()
            or identity.system not in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
            or platform.system()!=identity.system or case.status!='PASS' or case.retained
            or json_bytes(case.recipe)!=json_bytes(expected) or case.planned['key']!=expected['key']):
        raise ValueError('installed storage lifecycle requires its original frozen assigned native recipe')
    linux=identity.system=='Linux'
    configured_close = expected['id'] == 'R04'
    environment=private_environment(case,inputs);helper=expected['parameters']['frontend']=='helper'
    sqlite = expected['operation'] == 'sqlite-profile'
    ufs1=expected['operation']=='linux-ufs1-file'
    d02=expected['operation']=='debian-ufs2-helper'
    d04=expected['operation']=='fedora-ufs2-namespace'
    d05 = expected['id'] == 'D05'
    ufs2_namespace = expected['operation'] == 'linux-ufs2-namespace'
    v01 = expected['id'] == 'V01'
    force = expected['id'] == 'L03'
    binary_keyfiles = expected['parameters']['profile']['credential'] == 'keyfile'
    filesystem = expected['parameters']['profile']['filesystem']
    ntfs = linux and filesystem == 'ntfs'
    netbsd_disklabel = identity.system == 'NetBSD' and filesystem in CGD_DISKLABEL_MOUNTS
    cli = CliStorageFrontend(case,inputs,identity,state,environment,owner=owner) if d02 or not helper else None
    ntfs_driver = require_native_ntfs(case, identity, environment) if ntfs else None
    if netbsd_disklabel and filesystem == 'ntfs':
        from lurker_lab.suites.netbsd.netbsd_ntfs_case import admit_ntfs
        admit_ntfs(case, environment)
    if netbsd_disklabel and filesystem in {'hammer2', 'zfs', *CGD_REFUSE_FILESYSTEMS}:
        require_netbsd_cgd_tools(case, filesystem)
    if identity.system == 'DragonFly' and filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        require_dragonfly_fuse_tools(case, filesystem)
    if v01 and linux and filesystem == 'exfat':
        require_exfat_formatter(case)
    if v01 and linux and filesystem == 'hammer2':
        require_hammer2_formatter(case)
    if v01 and linux and filesystem == 'zfs':
        require_zfs_tools(case)
    if v01 and linux and filesystem == 'apfs':
        require_apfs_formatter(case)
    driver_sha256 = None
    if d02:
        driver_sha256 = admit_debian_ufs2(case,inputs,identity,state)
    elif d04:
        driver_sha256 = admit_fedora_ufs2(case,inputs,identity,state)
    elif d05 or (linux and v01) or ntfs:
        try:
            unrelated=unrelated_account()
        except (KeyError,OSError,ValueError) as error:
            case.block('setup',{'capability':'unrelated-account','problem':str(error)})
        if d05:
            verify_leap_rpm(case,inputs,identity,state)
            driver_sha256=verify_ufs_drivers(case,identity,inputs.native_providers or {})
    if ufs2_namespace:
        driver_sha256=admit_corrected_ufs2_driver(case,inputs)
    if ufs1:
        module_sha256 = admit_writable_ufs1(case, identity)
    if ufs1 or d02 or d04 or d05 or ufs2_namespace:
        formatter=read_ufs_formatter(environment)
        if not formatter['ready']:
            case.block('setup',{'capability':'tool.makefs-freebsd','observed':formatter})
        case.add_evidence('ufs-formatter',formatter)
        case.check('ufs-formatter-ready',True)
    frontend = (HelperStorageFrontend(case,inputs,identity,state,environment,owner=owner,
                                      **({'creator': cli} if d02 else {})) if helper else cli)
    profile_identity = None
    if sqlite:
        require_sqlite_runtime(case, inputs, environment)
        payloads = None
    else:
        payloads = prepare_storage_case_inputs(case, archive)
    _,before=capture_storage(case,inputs,identity,environment,'storage-before')
    if before.get('valid') is not True:
        case.block('setup',{'capability':'native-storage-inventory','problem':'native-storage-inventory-unavailable'})
    case.check('storage-inventory-readable',True)
    fixture_options={'ufs2_driver_sha256':driver_sha256} if d02 or d04 or d05 or ufs2_namespace else {}
    fixtures = {'Linux': LinuxStorageFixture, 'FreeBSD': FreeBSDStorageFixture, 'NetBSD': NetBSDStorageFixture,
                'OpenBSD': OpenBSDStorageFixture, 'DragonFly': DragonFlyStorageFixture}
    try:fixture=fixtures[identity.system](case,inputs,identity,environment,owner,**fixture_options)
    except (OSError,ValueError):
        case.block('setup',{'capability':'protected-os-python','problem':'native-storage-authority-unavailable'})
    ready=False;secret=None;cleanup=None
    def observe(action,assertion):
        try:return fixture.call(action)
        except StorageFixtureFailure as error:
            result=error.result
            case.check(assertion,False,argv=result.get('argv',[]),exit_value=result.get('exit'),
                       duration_ms=result.get('duration_ms',0),log=result.get('published_log'),
                       failure_reason='timeout' if result.get('status') in {'timeout','observer-timeout'} else 'assertion')
    try:
        prepared=observe('prepare','source-parent-admitted');claim=prepared['claim']
        parent = claim['source_parent_identity']
        if configured_close and not linux:
            source_ready = storage_leaf_matches(claim['source_parent'], parent, 0, parent['gid'], mode=0o40755)
        else:
            source_ready = storage_leaf_matches(claim['source_parent'], parent, identity.uid, os.getgid())
        case.check('source-parent-admitted', source_ready and claim['source'] is None)
        case.check('mountpoint-admitted',storage_leaf_matches(claim['mountpoint'],claim['mountpoint_identity'],identity.uid,os.getgid()))
        if helper:frontend.capabilities()
        if binary_keyfiles:
            keys, original_keys = prepare_binary_keyfiles(case, negative=not force)
            original_key = {'keyfile': (keys['original.bin'], original_keys['original.bin'])}
            copied_key = {'keyfile': (keys['clone.bin'], original_keys['clone.bin'])}
        else:
            secret = credential_entry_secret() if expected['id'] == 'R07' else secrets.token_urlsafe(32).encode('ascii')
            original_key = copied_key = {}
        created=frontend.command('create',claim['image'],claim['mountpoint'],secret,**original_key)
        # Bind the new image before a failed publication check can start cleanup.
        checks = replace_closed_image(case, frontend, fixture, secret, original_key.get('keyfile'), before) if force else {}
        bound=observe('bind-source','created-source-owned')['claim'];original=bound['source'];profile=bound['profile']
        for name, value in checks.items():
            case.check(name, value)
        case.check('created-source-owned',original['uid']==identity.uid and original['gid']==os.getgid()
                   and original['mode']==0o100600 and original['links']==1
                   and original['bytes']==expected['parameters']['profile']['source_bytes']
                   and (not helper or d02 or not linux or helper_created_source_matches(created,original,identity.uid,os.getgid())))
        # OpenBSD identifies the actual CRYPTO backend when the native disk is open.
        if netbsd_disklabel:
            case.check('created-backend-match', netbsd_backend_matches(profile, verification='disklabel'))
        elif identity.system != 'OpenBSD':
            case.check('created-backend-match',storage_default_backend_matches(
                profile,identity.system,luks_format=bound.get('luks_format','luks2'),
                credential=expected['parameters']['profile']['credential']))
        if configured_close:
            root_path = {'Linux': linux_root_path, 'FreeBSD': freebsd_root_path, 'NetBSD': netbsd_root_path,
                         'OpenBSD': openbsd_root_path, 'DragonFly': freebsd_root_path}[identity.system]
            try:
                protected = mount_root_metadata(root_path(bound['source_parent'], True).lstat())
            except (OSError, ValueError):
                protected = {}
            expected_parent = bound['source_parent_identity']
            if linux:
                expected_parent = expected_parent | {'uid': 0, 'gid': 0, 'mode': 0o40711}
            case.add_evidence('configured-source-directory', protected)
            case.check('configured-source-protected', bound.get('configured_close') is True
                       and protected == expected_parent)
        for phase in ('write','append','verify'):
            opened_result=frontend.command('open-'+phase,claim['image'],claim['mountpoint'],secret,
                                           **({'source':original} if linux else {}), **copied_key)
            opened=observe('observe-open-'+phase,'open-'+phase+'-source-chain-match')
            chain=opened['state']['current_chain']
            case.check('open-'+phase+'-source-chain-match',storage_open_chain_matches(chain,bound,identity)
                       and (not ntfs or chain['mount']['filesystem'] == ntfs_driver)
                       and (not helper or not linux or helper_opened_source_matches(opened_result,chain,phase)))
            try:
                with fixture.mount_guard() as guard:mounted=guard.check()
            except (OSError,ValueError):mounted=None
            case.check('open-'+phase+'-mount-identity-match',mounted is not None and json_bytes(mounted)==json_bytes(chain['mount']))
            case.check('open-'+phase+'-caller-match',os.getuid()==os.geteuid()==identity.uid
                       and mounted['root']['uid']==identity.uid and mounted['root']['gid']==os.getgid()
                       and mounted_mode_matches(mounted, mounted['root']['mode'], 0o40700))
            case.check('open-'+phase+'-writable',mounted['readonly'] is False)
            if ufs1:
                loaded=read_ufs_module(identity,require_loaded=True)
                case.add_evidence('open-'+phase+'-ufs-module',loaded)
                case.check('open-'+phase+'-ufs-module-match',loaded['ready']
                           and loaded['module'].get('sha256')==module_sha256)
            if sqlite:
                receipt = storage_payload_case(case, inputs, fixture, None, phase, expected_profile=profile_identity)
                profile_identity = receipt['receipt']['profile_identity']
            else:
                storage_payload_case(case, inputs, fixture, payloads, phase)
                if phase == 'write':
                    storage_payload_case(case, inputs, fixture, payloads, 'namespace')
                    if expected['id'] == 'V05':
                        observe_file_duplicate_opens(case, frontend, fixture, payloads)
                    elif expected['id'] in {'V06', 'R04'}:
                        observe_busy_close(case, frontend, fixture, payloads)
                    elif force:
                        refuse_open_replacement(case, frontend, fixture, original_key.get('keyfile'), payloads)
                if d05 and phase=='verify':
                    verify_reopened_access(case,fixture,unrelated)
                if ntfs:
                    verify_reopened_access(case, fixture, unrelated, filesystem='ntfs', phase=phase)
                if v01 and not linux and phase == 'verify':
                    observe_bsd_file_lifecycle(case, fixture, payloads)
                if v01 and linux and phase == 'verify':
                    if not ntfs:
                        verify_reopened_access(case,fixture,unrelated,filesystem=filesystem)
                    observe_features = {'apfs': observe_apfs_features, 'btrfs': observe_btrfs_features,
                                        'exfat': observe_exfat_features, 'ext4': observe_ext4_features,
                                        'hammer2': observe_hammer2_features,
                                        'ntfs': observe_ntfs_features, 'ufs1': observe_ufs1_features, 'ufs2': observe_ufs2_features,
                                        'xfs': observe_xfs_features, 'zfs': observe_zfs_features}[filesystem]
                    try:
                        with fixture.mount_guard() as guard:
                            features=observe_features(guard,chain[filesystem],unrelated.pw_uid)
                    except (OSError, ValueError) as error:
                        features={'error_type':type(error).__name__, 'errno':getattr(error, 'errno', None)}
                    case.add_evidence(filesystem+'-filesystem-features',features)
                    case.check(filesystem+'-feature-observations-recorded',
                               features.keys()=={'journal','copy-on-write','acl'})
            closed=frontend.command('close-'+phase,claim['image'],claim['mountpoint'])
            case.check('close-'+phase+'-original-processes-terminal',storage_original_command_terminal(closed) and not case.retained)
            released=observe('observe-close-'+phase,'close-'+phase+'-native-resources-released')
            case.check('close-'+phase+'-native-resources-released', storage_resources_released(released['state'], identity.system))
            if ufs2_namespace:
                case.check('close-'+phase+'-ufs2-driver-terminal',released['state']['release'].get('ufs2_driver_terminal') is True)
            if phase == 'write' and expected['id'] == 'N01':
                netbsd_missing_sidecar(case, frontend, fixture, secret)
            if phase == 'write' and expected['id'] == 'V04':
                if linux:
                    observe_wrong_luks_passphrase(case, frontend, fixture, secret)
                else:
                    observe_bsd_passphrase_refusal(case, frontend, fixture, secret)
            if phase == 'write' and expected['id'] == 'R07':
                observe_credential_refusals(case, frontend, fixture, secret)
            if phase == 'write' and expected['id'] == 'R08':
                observe_changed_keyfile(case, frontend, fixture, (keys['changed.bin'], original_keys['changed.bin']))
        final=observe('verify-closed','source-identity-stable')
        case.check('source-identity-stable',final['claim']['source']==original and final['claim']['profile']==profile
                   and final['state']['status']=='closed' and final['state']['next_phase']==3)
        if binary_keyfiles:
            case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in keys.items()} == original_keys)
        try:installed=installed_package_unchanged(state)
        except (OSError,ValueError,KeyError,TypeError):installed={'bytes_match':False,'admin_owned':False}
        case.add_evidence('installed-source-final',installed)
        case.check('installed-source-unchanged',installed.get('bytes_match') is True and installed.get('admin_owned') is True)
        ready=True
    finally:
        # The generated credential stays in the private frontend calls only.
        secret=None
        cleanup=cleanup_storage_smoke(case,inputs,identity,environment,frontend,fixture,before)
        if binary_keyfiles:
            private = cleanup_private_trees(case) if cleanup['clean'] else {'clean': False}
            case.add_evidence('keyfile-private-cleanup', private)
            if not private['clean'] and case.cleanup == 'clean':
                case.cleanup = 'retained'
                case.retained.append({'kind': 'binary-keyfile-inputs', 'operation': str(case.work), 'reason': 'protocol'})
    if ready:
        case.check('native-inventory-restored',cleanup['inventory_restored'] and not case.retained)
        case.check('cleanup-complete',cleanup['clean'] and (not binary_keyfiles or private['clean']))


def linux_storage_smoke(case,inputs,identity,state,archive,owner):
    if identity.system!='Linux':
        raise ValueError('Linux installed storage requires its assigned native host')
    return installed_storage_smoke(case,inputs,identity,state,archive,owner)
