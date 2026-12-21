"""S03/S04 frozen lifecycle expectations; registration requires every native adapter."""

from lurker_lab.suites.planning.catalog import DIMENSIONS, assertion, key_for
from lurker_lab.suites.interfaces.helper_protocol import helper_capabilities
from .mounted_namespace import NAMESPACE_ACTIONS
from .mounted_payload import payload_actions
from .payload_spec import storage_sources
from lurker_lab.suites.schema import case_key
from .storage_commands import default_storage_profile


UFS1_FILE_CASES = {"D01": ("archlinux", "arch"), "D03": ("ubuntu", "deb")}
UFS1_FILE_PACKAGES = {'archlinux': 'arch', 'debian': 'deb', 'fedora': 'rpm',
                     'gentoo': 'portage', 'opensuse': 'rpm', 'ubuntu': 'deb'}


def storage_case_recipe(host, identifier, *, filesystem=None, backend=None, credential=None, cipher=None):
    if identifier == 'V09' and host == 'dragonflybsd':
        from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import dragonfly_luks1_profile_recipe
        if filesystem is not None or backend != 'luks1':
            raise ValueError('DragonFly V09 requires LUKS1 on its default UFS1')
        return dragonfly_luks1_profile_recipe(cipher, credential)
    if cipher is not None:
        raise ValueError('This CLI storage recipe has no selectable cipher')
    if identifier == 'N06':
        from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
        if (host != 'netbsd' or filesystem not in (None, 'zfs') or backend not in (None, 'cgd')
                or credential not in (None, 'passphrase')):
            raise ValueError('N06 requires an assigned NetBSD CGD and ZFS passphrase vault')
        return netbsd_reboot_recipe(identifier)
    linux_backend = 'luks' if backend is None else backend
    if identifier == 'V10':
        if host == 'netbsd':
            from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
            if filesystem is not None or backend not in (None, 'cgd') or credential not in (None, 'passphrase'):
                raise ValueError('NetBSD V10 requires a CGD passphrase vault with default FFSv2')
            return netbsd_reboot_recipe()
        if host == 'openbsd':
            from lurker_lab.suites.openbsd.openbsd_reboot_recipe import openbsd_reboot_recipe
            if filesystem is not None or backend not in (None, 'softraid') or credential not in (None, 'passphrase'):
                raise ValueError('OpenBSD V10 requires a CRYPTO passphrase vault with default FFSv2')
            return openbsd_reboot_recipe()
        if host == 'dragonflybsd':
            from lurker_lab.suites.dragonfly.dragonfly_reboot_recipe import dragonfly_reboot_recipe
            if filesystem is not None or backend not in (None, 'luks1') or credential not in (None, 'passphrase'):
                raise ValueError('DragonFly V10 requires a LUKS1 passphrase vault with its default UFS1')
            return dragonfly_reboot_recipe()
        from lurker_lab.suites.linux.linux_reboot_recipe import BACKENDS, linux_reboot_recipe
        if filesystem is not None or linux_backend not in BACKENDS or credential not in (None, 'passphrase'):
            raise ValueError('Linux V10 requires an assigned passphrase vault with Btrfs')
        return linux_reboot_recipe(host, backend=linux_backend)
    if identifier == 'L03':
        from lurker_lab.suites.linux.linux_force_recipe import linux_force_recipe
        if filesystem is not None or linux_backend != 'luks':
            raise ValueError('L03 requires the default native LUKS2 file profile')
        return linux_force_recipe(host, 'passphrase' if credential is None else credential)
    if identifier == 'Y01':
        if (host != 'dragonflybsd' or filesystem is not None or backend not in (None, 'luks1')
                or credential not in (None, 'passphrase')):
            raise ValueError('The Y01 LUKS1 case requires the assigned native DragonFly UFS1 file')
        return dragonfly_luks1_lifecycle_recipe()
    if identifier == 'V01':
        if host in {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
            from lurker_lab.suites.bsd.bsd_file_lifecycle import bsd_file_lifecycle_recipe
            return bsd_file_lifecycle_recipe(host, backend, filesystem=filesystem)
        if filesystem == 'ufs2':
            from lurker_lab.suites.linux.linux_ufs2_namespace_recipe import linux_ufs2_namespace_recipe
            return linux_ufs2_namespace_recipe(host, identifier, backend=linux_backend)
        if filesystem == 'ufs1':
            return linux_ufs1_lifecycle_recipe(host, linux_backend)
        if filesystem == 'ntfs':
            from lurker_lab.suites.linux.linux_ntfs_case import linux_ntfs_recipe
            return linux_ntfs_recipe(host, identifier, backend=linux_backend)
        if filesystem is not None:
            from lurker_lab.suites.linux.linux_block_file_recipe import linux_block_file_recipe
            return linux_block_file_recipe(host, filesystem, backend=linux_backend)
        from lurker_lab.suites.linux.linux_btrfs_recipe import linux_btrfs_recipe
        return linux_btrfs_recipe(host, backend=linux_backend)
    if identifier == 'V04':
        from lurker_lab.suites.bsd.bsd_passphrase_refusal import ROUTES, bsd_passphrase_refusal_recipe
        if host in ROUTES:
            return bsd_passphrase_refusal_recipe(host, backend)
        from lurker_lab.suites.linux.linux_luks_refusal_recipe import linux_luks_refusal_recipe
        return linux_luks_refusal_recipe(host, backend=linux_backend)
    if identifier == 'V05':
        from .storage_duplicate_recipe import bsd_duplicate_recipe, linux_duplicate_recipe
        if host in {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
            return bsd_duplicate_recipe(host, backend)
        return linux_duplicate_recipe(host, backend=linux_backend)
    if identifier in {'V06', 'R04'}:
        from .storage_busy_recipe import bsd_busy_recipe, linux_busy_recipe
        if host in {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}:
            return bsd_busy_recipe(host, identifier=identifier)
        return linux_busy_recipe(host, backend=linux_backend, identifier=identifier)
    if identifier == 'V08':
        from .storage_options_recipe import storage_options_recipe
        return storage_options_recipe(host)
    if identifier == 'V09' and host == 'netbsd':
        from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import netbsd_cgd_metadata_recipe
        return netbsd_cgd_metadata_recipe()
    if identifier == 'V09' and host == 'openbsd':
        from lurker_lab.suites.openbsd.openbsd_softraid_recipe import openbsd_softraid_metadata_recipe
        if filesystem is not None or backend not in (None, 'softraid') or credential not in (None, 'passphrase'):
            raise ValueError('OpenBSD V09 requires the assigned softraid CRYPTO passphrase route')
        return openbsd_softraid_metadata_recipe()
    if identifier == 'L05':
        from lurker_lab.suites.linux.linux_ufs2_namespace_recipe import linux_ufs2_namespace_recipe
        return linux_ufs2_namespace_recipe(host)
    if identifier == 'L04':
        from lurker_lab.suites.linux.linux_ntfs_case import linux_ntfs_recipe
        if filesystem not in (None, 'ntfs') or backend not in (None, 'luks'):
            raise ValueError('L04 requires the assigned LUKS2 NTFS profile')
        return linux_ntfs_recipe(host)
    if identifier == 'D02':
        from lurker_lab.suites.linux.debian_ufs2_recipe import debian_ufs2_recipe
        if host != 'debian':
            raise ValueError('D02 requires its assigned Debian host')
        return debian_ufs2_recipe()
    if identifier == 'D05':
        from lurker_lab.suites.linux.opensuse_ufs2_recipe import opensuse_ufs2_recipe
        return opensuse_ufs2_recipe(host)
    if identifier == 'D04':
        from lurker_lab.suites.linux.fedora_ufs2_recipe import fedora_ufs2_recipe
        if host != 'fedora':
            raise ValueError('D04 requires its assigned Fedora host')
        return fedora_ufs2_recipe()
    if identifier == 'R01':
        from .sqlite_recipe import sqlite_profile_recipe
        return sqlite_profile_recipe(host)
    if identifier == 'R06':
        from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_handoff_recipe
        if filesystem is not None or backend not in (None, default_storage_profile(host)['backend']):
            raise ValueError('desktop handoff requires the default native file profile')
        return desktop_handoff_recipe(host)
    if identifier == 'R07':
        from lurker_lab.suites.dragonfly.dragonfly_credential import dragonfly_credential_recipe
        if (host != 'dragonflybsd' or filesystem is not None or backend not in (None, 'luks1')
                or credential not in (None, 'passphrase')):
            raise ValueError('The R07 file case requires the default DragonFly LUKS1 vault')
        return dragonfly_credential_recipe()
    if identifier == 'R08':
        from .storage_keyfile_regression import (dragonfly_keyfile_regression_recipe, freebsd_keyfile_regression_recipe,
                                                 linux_keyfile_regression_recipe)
        if host == 'freebsd':
            if filesystem is not None or backend not in (None, 'geli'):
                raise ValueError('FreeBSD keyfile regression requires the fixed native GELI UFS2 route')
            return freebsd_keyfile_regression_recipe()
        if host == 'dragonflybsd':
            if filesystem is not None or backend not in (None, 'luks1'):
                raise ValueError('DragonFly keyfile regression requires the fixed native LUKS1 UFS1 route')
            return dragonfly_keyfile_regression_recipe()
        return linux_keyfile_regression_recipe(host, linux_backend)
    if identifier == 'N01':
        from lurker_lab.suites.netbsd.netbsd_recovery_recipe import netbsd_recovery_recipe
        return netbsd_recovery_recipe(host)
    if identifier in {"N03", "N04"}:
        from lurker_lab.suites.netbsd.netbsd_ntfs_recipe import netbsd_cryfs_namespace_recipe, netbsd_ntfs_recipe
        if host != "netbsd":
            raise ValueError("The NTFS case requires its assigned NetBSD host")
        return netbsd_ntfs_recipe() if identifier == "N03" else netbsd_cryfs_namespace_recipe()
    if identifier in UFS1_FILE_CASES:
        return ufs1_distribution_recipe(host, identifier)
    return storage_smoke_recipe(host, identifier)


def dragonfly_luks1_lifecycle_recipe():
    recipe = storage_smoke_recipe('dragonflybsd', 'S03')
    recipe.update(id='Y01', key=recipe['key'].replace('/S03/', '/Y01/').replace('/container/', '/inner/'), suite='platform')
    return recipe


def linux_ufs1_lifecycle_recipe(host, backend):
    if host not in UFS1_FILE_PACKAGES or backend not in {'luks', 'luks1', 'veracrypt'}:
        raise ValueError('V01 requires the assigned Linux UFS1 file profile')
    key = f'{host}/V01/{backend}/ufs1/inner/file/mixed/cli/passphrase/aes/default'
    recipe = ufs1_file_recipe(host, 'V01', key, 'storage', UFS1_FILE_PACKAGES[host])
    if backend != 'luks':
        recipe['parameters']['profile']['backend'] = backend
        recipe['parameters']['create_profile'] = {'backend': backend, 'cipher': 'aes'}
    checks = recipe['assertions']
    offset = next(i + 1 for i, check in enumerate(checks) if check['id'] == 'payload-verify-source-chain-stable')
    checks[offset:offset] = [assertion(name) for name in ('reopened-ufs1-owner-access', 'reopened-ufs1-unrelated-access-denied',
                                                         'ufs1-feature-observations-recorded')]
    return recipe


def ufs1_distribution_recipe(host, identifier):
    if identifier not in UFS1_FILE_CASES or host != UFS1_FILE_CASES[identifier][0]:
        raise ValueError("UFS1 distribution case requires its assigned native host")
    key = f"{host}/{identifier}/luks/ufs1/container/file/mixed/cli/passphrase/aes/default"
    return ufs1_file_recipe(host, identifier, key, 'platform', UFS1_FILE_CASES[identifier][1])


def ufs1_file_recipe(host, identifier, key, suite, package_format):
    case_key(key)
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(key=key, id=identifier, suite=suite, operation='linux-ufs1-file')
    parameters = recipe["parameters"]
    parameters.update(
        create_selection="explicit-native-cli",
        filesystem_option="ufs1",
        package_format=package_format,
    )
    parameters["profile"].update(filesystem="ufs1", native_filesystem="ufs", sector_bytes=512)
    assertions = []
    for item in recipe["assertions"]:
        assertions.append(item)
        label = item["id"]
        if label == "installed-artifact-match":
            assertions.extend((assertion("ufs-module-selected"), assertion("ufs-formatter-ready")))
        elif label.startswith("open-") and label.endswith("-writable"):
            assertions.append(assertion(label.removesuffix("-writable") + "-ufs-module-match"))
    recipe["assertions"] = assertions
    return recipe


def storage_smoke_key(host, identifier):
    profile=default_storage_profile(host)
    if identifier not in {'S03','S04'}:raise ValueError('unknown default-container smoke case')
    values=dict.fromkeys(DIMENSIONS,'none')
    values.update(backend=profile['backend'],filesystem=profile['filesystem'],role='container',source='file',
                  privilege='login-user' if host=='macos' else 'mixed',frontend='cli' if identifier=='S03' else 'helper',
                  credential='passphrase',cipher='aes',variant='default')
    key='/'.join((host,identifier,*(values[name] for name in DIMENSIONS)))
    case_key(key)
    return key


def storage_command_assertions(frontend, label):
    if frontend not in {'cli','helper'}:raise ValueError('unknown installed storage frontend')
    result=[assertion(label+'-installed-source-match'),assertion(label+'-completed'),
            assertion(label+'-private-protocol-valid'),assertion(label+'-exit',0)]
    if frontend=='helper':
        result += [assertion(label+'-'+name) for name in ('response-json-valid','response-ok','response-error-absent','stderr-empty')]
    return result


def storage_smoke_recipe(host, identifier):
    profile=default_storage_profile(host);key=storage_smoke_key(host,identifier)
    helper=identifier=='S04';frontend='helper' if helper else 'cli'
    steps=[assertion('installed-artifact-match')]
    if helper:steps.append(assertion('installed-helper-admitted'))
    steps += [assertion(name) for name in ('pinned-inputs-match','storage-inventory-readable',
                                          'source-parent-admitted','mountpoint-admitted')]
    if helper:
        steps += [assertion('capabilities-completed'),assertion('capabilities-exit',0),
                  assertion('capabilities-json-valid'),assertion('capabilities-match')]
    steps += storage_command_assertions(frontend,'create')
    steps.append(assertion('created-source-owned'))
    if host != 'openbsd':
        steps.append(assertion('created-backend-match'))
    for phase in ('write','append','verify'):
        steps += storage_command_assertions(frontend,'open-'+phase)
        steps += [assertion('open-'+phase+'-'+name) for name in
                  ('source-chain-match','mount-identity-match','caller-match','writable')]
        steps += [assertion('payload-'+phase+'-'+action) for action in payload_actions(phase)]
        steps += [assertion('payload-'+phase+'-source-chain-stable')]
        if phase=='write':
            steps += [assertion('namespace-'+action) for action in NAMESPACE_ACTIONS]
            steps += [assertion('namespace-source-chain-stable')]
        steps += storage_command_assertions(frontend,'close-'+phase)
        steps += [assertion('close-'+phase+'-'+name) for name in ('original-processes-terminal','native-resources-released')]
    steps += [assertion(name) for name in ('source-identity-stable','installed-source-unchanged',
                                          'native-inventory-restored','cleanup-complete')]
    parameters={'profile':profile,'inputs':storage_sources(),'frontend':frontend,
                'create_selection':'explicit-native-helper' if helper else 'implicit-native-cli',
                'first_open_selection':'explicit-native','reopen_selection':'auto',
                'credential_generation':'url-safe-random-32-bytes','credential_storage':'memory-only',
                'input_channel':'private-json-pipe' if helper else 'private-hidden-terminal',
                'output_policy':'withhold','force':False,'filesystem_option':None,
                'access_mode_option':None,'namespace':True,'payload_phases':['write','append','verify']}
    if helper:parameters['capabilities']=helper_capabilities(profile['system'])
    return {'schema':1,'key':key,'id':identifier,'host':host,'suite':'smoke',
            'operation':'helper-storage' if helper else 'cli-storage','artifact_kind':'installed',
            'timeout_seconds':7200,'requires':[key_for(host,'B05')],'fixture':'encrypted-file',
            'privilege':'login-user' if host=='macos' else 'mixed','phase':'exercise',
            'cleanup':'release-owned-storage','parameters':parameters,'assertions':steps}
