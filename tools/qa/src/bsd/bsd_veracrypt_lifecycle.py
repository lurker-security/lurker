"""Verify the original BSD VeraCrypt filesystem through explicit and Auto opens."""

import os
from pathlib import Path
import re
import secrets
from uuid import UUID

from lurker_lab.common.records import json_bytes
from .bsd_file_lifecycle import BSD_FILE_ASSERTIONS
from .bsd_veracrypt_evidence import owned_native_session
from .bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from .bsd_veracrypt_filesystem import (administrator_dragonfly_veracrypt_fuse_source,
                                      administrator_openbsd_veracrypt_provider_source, native_veracrypt_filesystem)
from .bsd_veracrypt_keyfile import ROUTES, admit_bsd_veracrypt_case
from .bsd_veracrypt_profile import BSDVeraCryptProfile, bsd_veracrypt_profile_recipe
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.dragonfly.dragonfly_fat32_case import read_fat32_geometry
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE, administrator_dragonfly_mount_source
from lurker_lab.suites.dragonfly.dragonfly_plain_fuse import require_dragonfly_fuse_tools
from lurker_lab.suites.dragonfly.dragonfly_veracrypt_header import native_header_profiles
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import (FREEBSD_FUSE_FILESYSTEMS, FREEBSD_MD_FILESYSTEM_MOUNTS,
                                      administrator_freebsd_veracrypt_md_source)
from lurker_lab.suites.freebsd.freebsd_plain_ufs2 import FREEBSD_FUSE_BACKINGS
from lurker_lab.suites.freebsd.freebsd_storage_smoke import require_freebsd_ext4_tools, require_freebsd_hammer2_tools, require_freebsd_zfs_tools
from lurker_lab.suites.freebsd.freebsd_zfs_identity import freebsd_vault_pool_exported
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, require_openbsd_exchange_tools
from lurker_lab.common.openbsd_guard import administrator_python as openbsd_python
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source as openbsd_mount_source
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_source_digest import read_veracrypt_header_regions


def bsd_veracrypt_lifecycle_recipe(host, identifier='V01', *, filesystem=None, assigned=False):
    if identifier != 'V01' and (host != 'dragonflybsd' or identifier != 'Y02'):
        raise ValueError('VeraCrypt requires its assigned BSD file lifecycle')
    alternate_filesystems = {('freebsd', 'ufs1'), ('openbsd', 'ufs1'), ('dragonflybsd', 'ufs1'), ('dragonflybsd', 'fat32')}
    alternate_filesystems.update(('freebsd', name) for name in FREEBSD_MD_FILESYSTEM_MOUNTS)
    alternate_filesystems.update(('dragonflybsd', name) for name in DRAGONFLY_ENCRYPTED_FUSE)
    alternate_filesystems.update(('openbsd', name) for name in OPENBSD_EXCHANGE_TOOLS)
    if filesystem is not None and (identifier != 'V01' or (host, filesystem) not in alternate_filesystems):
        raise ValueError('VeraCrypt requires its assigned native BSD filesystem')
    if assigned:
        approved = ((host == 'dragonflybsd' and identifier in {'V01', 'Y02'}
                     and filesystem in {None, 'ufs1', *DRAGONFLY_ENCRYPTED_FUSE})
                    or (host == 'openbsd' and identifier == 'V01' and filesystem in {None, 'ufs1', *OPENBSD_EXCHANGE_TOOLS}))
        if not approved:
            raise ValueError('VeraCrypt requires its assigned BSD partition case')
    recipe = bsd_veracrypt_profile_recipe(host, 'aes', 'passphrase')
    system, default_filesystem = ROUTES[host]
    recipe.update(id=identifier, key=recipe['key'].replace('/V09/', f'/{identifier}/'),
                  suite='storage' if identifier == 'V01' else 'platform', timeout_seconds=2400)
    recipe['parameters']['inputs'] = storage_sources()
    if assigned:
        recipe.update(key=recipe['key'].replace('/inner/file/', '/inner/device/'), fixture='assigned-gpt-partition')
        recipe['parameters']['assigned_partition'] = True
    if filesystem is not None:
        recipe['key'] = recipe['key'].replace(f'/{default_filesystem}/', f'/{filesystem}/')
        recipe['parameters']['filesystem_option'] = filesystem
    if filesystem == 'fat32':
        recipe['key'] = recipe['key'].removesuffix('/default') + '/exchange'
    if host == 'dragonflybsd' and assigned:
        recipe['requires'].append(recipe['key'].replace('/inner/device/', '/inner/file/'))
    inner = filesystem or default_filesystem
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable',
                                         'pinned-inputs-match', 'create-terminal-protocol')]
    if assigned:
        checks.insert(1, assertion('assigned-partition-admitted'))
    checks.extend((assertion('create-exit', 0), assertion('created-source-owned'), assertion('create-left-no-attachment')))
    if system == 'DragonFly' and not assigned:
        checks.append(assertion('native-encryption-profile-match'))
    for phase in ('write', 'append', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-' + inner + '-mount')))
        if system != 'DragonFly' and phase == 'write':
            checks.append(assertion('native-encryption-profile-match'))
        if identifier == 'Y02' or (assigned and inner == 'hammer2'):
            checks.append(assertion(phase + '-hammer2-data-cluster-stable'))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if identifier == 'V01' and phase == 'verify':
            checks.extend(assertion(name) for name in BSD_FILE_ASSERTIONS)
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-released')))
    checks.extend(assertion(name) for name in ('original-headers-preserved', 'installed-source-unchanged', 'cleanup-complete'))
    recipe['assertions'] = checks
    return recipe


class BSDVeraCryptLifecycle(BSDVeraCryptProfile):
    def create_source(self, secret, filesystem_option):
        self.source.parent.mkdir(mode=0o700)
        options = ['--filesystem', filesystem_option] if filesystem_option is not None else []
        return self.terminal('create', 'create', ['--cipher', 'aes', *options, self.source, '--size=512MiB'], secret)

    def lifecycle_header_digests(self, label):
        return self.header_digests()

    def observe(self, label, *, cleanup=False, alias=None):
        exchange = (self.openbsd_filesystem in OPENBSD_EXCHANGE_TOOLS and alias is None
                    and self.case.recipe['key'] == bsd_veracrypt_lifecycle_recipe(
                        'openbsd', filesystem=self.openbsd_filesystem)['key'])
        wrong_path = False
        if exchange:
            volume, listing = self.mounted_session(label, cleanup=cleanup)
            wrong_path = not owned_native_session(self.baseline, listing, self.source, self.mountpoint)
            if wrong_path and not owned_native_session(self.baseline, listing, self.source, volume['auxiliary']):
                raise ValueError('The session belongs to a different VeraCrypt mount.')
        else:
            volume = super().observe(label, cleanup=cleanup, alias=alias)
        if self.openbsd_filesystem is None:
            return volume
        row = self.engine_volume(label + '-private-engine', cleanup=cleanup, include_auxiliary=True)
        device = re.fullmatch(r'(/dev/vnd(?:0|[1-9][0-9]{0,4}))c', row.get('device', ''))
        if device is None or row.get('auxiliary') != volume['auxiliary']:
            raise ValueError('OpenBSD VeraCrypt listing does not identify the original auxiliary provider')
        provider = device[1] + 'a'
        program = administrator_openbsd_veracrypt_provider_source(self.openbsd_filesystem)
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': self.owner, 'path': self.mountpoint, 'provider': provider,
                   'auxiliary': volume['auxiliary'], 'source_bytes': self.original['bytes'], 'gid': os.getgid()}
        mapping = load_json(self.native(label + '-openbsd-provider', argv, cleanup=cleanup, control_input=json_bytes(request)))
        volume.update(provider=provider, openbsd_mapping=mapping, profile=row.get('profile'))
        if wrong_path:
            volume['reported_mountpoint'] = volume['auxiliary']
            if not cleanup:
                self.case.add_evidence(label + '-incorrect-session-path', volume)
                if self.volume is None and label == 'write-mounted':
                    self.volume = volume
                raise ValueError('The CLI listed the auxiliary mount instead of the requested mount.')
        return volume

    def close_argv(self):
        if self.volume and 'reported_mountpoint' in self.volume:
            return [*self.sudo, self.binary, 'unmount', '--method', 'veracrypt', str(self.source)]
        return super().close_argv()

    def read_mount_as_administrator(self, path):
        if path != self.mountpoint:
            raise ValueError('BSD statfs requires the original VeraCrypt mountpoint')
        self.mount_observations += 1
        reboot_options = {'allow_confirmed_reboot': True} if self.confirmed_handoff else {}
        source = (administrator_dragonfly_mount_source(veracrypt=True, case_id=self.case.recipe['id'],
                                                       filesystem=self.dragonfly_filesystem, **reboot_options)
                  if self.identity.system == 'DragonFly'
                  else openbsd_mount_source(**reboot_options))
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', source]
        request = {'schema': 1, 'lock': self.owner, 'path': path}
        prefix = 'reboot-' if self.after_reboot else ''
        result = self.native(f'{prefix}veracrypt-mount-statfs-{self.mount_observations}', argv,
                             control_input=json_bytes(request))
        return load_json(result)

    def observe_filesystem(self, label, filesystem, mount):
        if self.openbsd_filesystem is not None:
            return self.volume['openbsd_mapping']['filesystem']
        if self.dragonfly_filesystem in DRAGONFLY_ENCRYPTED_FUSE:
            return self.dragonfly_fuse(label, 'mounted')
        if self.freebsd_filesystem is not None:
            code = administrator_freebsd_veracrypt_md_source(filesystem)
            argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', code]
            provider = self.volume['source'].removesuffix('@DATA')
            request = {'schema': 1, 'lock': self.owner, 'mount': mount, 'source': provider}
            return load_json(self.native(label, argv, control_input=json_bytes(request)))
        if filesystem != 'fat32':
            return native_veracrypt_filesystem(self, label, self.volume, filesystem=filesystem)
        geometry = read_fat32_geometry(self, label, self.admin)
        if (geometry['image_bytes'] != self.image_bytes or geometry['uid'] != self.identity.uid
                or geometry['gid'] != os.getgid() or not 0 < geometry['total_bytes'] < self.image_bytes
                or geometry['cluster_bytes'] < 4096 or geometry['data_offset_bytes'] % 4096
                or re.fullmatch(r'[0-9a-f]{8}', geometry['volume_serial']) is None):
            raise ValueError('Native FAT32 geometry differs from the original exchange image')
        return {'filesystem': 'fat32', 'geometry': geometry}

    def dragonfly_fuse(self, label, action, *, cleanup=False):
        program = administrator_dragonfly_veracrypt_fuse_source(self.dragonfly_filesystem)
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': self.owner, 'path': self.mountpoint, 'source': self.volume['source'],
                   'source_bytes': self.original.get('length_bytes', self.image_bytes), 'action': action}
        return load_json(self.native(label, argv, cleanup=cleanup, control_input=json_bytes(request)))

    def released(self, label, *, cleanup=False):
        if not super().released(label, cleanup=cleanup):
            return False
        if self.dragonfly_filesystem in DRAGONFLY_ENCRYPTED_FUSE and self.volume is not None:
            return self.dragonfly_fuse(label + '-mapper-release', 'released', cleanup=cleanup) == {'released': True}
        if self.freebsd_filesystem == 'zfs' and self.volume is not None:
            def output(argv):
                tool, _ = administrator_file(argv[0])
                return self.native(label + '-pool-export', [*self.sudo, tool, *argv[1:]], cleanup=cleanup).decode('ascii')
            return freebsd_vault_pool_exported(self.volume['source'], output)
        return True

    def hammer2_cluster(self, phase):
        raw = self.native(phase + '-hammer2-clid', [*self.sudo, '/sbin/hammer2', '-s', self.mountpoint, 'pfs-clid', 'DATA'])
        value = raw.decode('ascii').strip()
        identifier = UUID(value)
        if str(identifier) != value or identifier.int == 0:
            raise ValueError('HAMMER2 DATA requires a canonical cluster identity')
        return value

    def prepare_mount_observation(self, *, after_reboot=False):
        system = self.identity.system
        _, self.probe = case_mount_probe(self.case, self.inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        if system == 'DragonFly':
            self.probe.dragonfly_authority = self.read_mount_as_administrator
        elif system == 'OpenBSD':
            self.probe.openbsd_authority = self.read_mount_as_administrator
        self.point = Path(self.mountpoint)
        self.mount_observations = 0

    def create_vault(self, secret):
        case = self.case
        parameters = case.recipe['parameters']
        filesystem_option = parameters.get('filesystem_option')
        system = self.identity.system
        assigned = parameters.get('assigned_partition', False)
        created = self.create_source(secret, filesystem_option)
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        header_digests = self.lifecycle_header_digests('before-payload')
        expected = case.recipe['parameters']['native_profile']
        if system == 'DragonFly' and not assigned:
            regions = read_veracrypt_header_regions(self.source, self.header_identity())
            profiles = native_header_profiles(regions, 'aes', secret, self.header_library)
            case.add_evidence('native-encryption-profile', profiles)
            case.check('native-encryption-profile-match', profiles['profiles'] == {'primary': expected, 'backup': expected})
        return header_digests

    def open_phase(self, phase, secret, original_fs):
        case = self.case
        parameters = case.recipe['parameters']
        filesystem_option = parameters.get('filesystem_option')
        system, default_filesystem = ROUTES[self.identity.host_id]
        inner = filesystem_option or default_filesystem
        expected = parameters['native_profile']
        backend = 'veracrypt'
        opened = self.terminal(phase, 'mount', [self.source, self.mountpoint], secret, backend=backend)
        case.check(phase + '-exit', opened['exit'])
        self.volume = self.observe(phase + '-mounted')
        mount = self.probe.read_mount(self.mountpoint)
        filesystem = self.observe_filesystem(phase + '-filesystem', filesystem_option, mount)
        provider = filesystem['vdev'] if self.freebsd_filesystem == 'zfs' else None
        profile = self.volume.get('profile') if self.openbsd_filesystem is not None else None
        if self.freebsd_filesystem:
            profile = self.native_profile(phase + '-engine-profile', provider=provider)
        stable_filesystem = {key: value for key, value in filesystem.items() if key != 'vdev'} if provider else filesystem
        facts = {'filesystem': filesystem, 'mount': mount, 'selection': backend}
        if self.openbsd_filesystem is not None:
            facts.update(provider=self.volume['provider'], auxiliary=self.volume['auxiliary'], mapping=self.volume['openbsd_mapping'])
        case.add_evidence(phase + '-native-filesystem', facts)
        case.check(phase + '-original-' + inner + '-mount', filesystem['filesystem'] == inner
                   and ('mount_id' not in filesystem or filesystem['mount_id'] == mount['mount_id'])
                   and (self.openbsd_filesystem is None or self.volume['openbsd_mapping']['mount_id'] == mount['mount_id'])
                   and mount['filesystem'] == self.volume['filesystem']
                   and mount['source'].removesuffix('@DATA') == self.volume['source'].removesuffix('@DATA')
                   and mount['root']['uid'] == self.identity.uid and mount['root']['gid'] == os.getgid()
                   and mount['root']['mode'] == 0o40700 and mount['readonly'] is False
                   and original_fs in (None, stable_filesystem)
                   and (not (self.freebsd_filesystem or self.openbsd_filesystem) or profile == expected))
        if system != 'DragonFly' and phase == 'write':
            if not (self.freebsd_filesystem or self.openbsd_filesystem):
                profile = self.native_profile()
            case.add_evidence('native-encryption-profile', profile)
            case.check('native-encryption-profile-match', profile == expected)
        return mount, stable_filesystem

    def close_phase(self, phase, mount):
        case = self.case
        case.check(phase + '-volume-before-close', self.observe(phase + '-before-close') == self.volume
                   and self.probe.read_mount(self.mountpoint) == mount)
        case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
        case.check(phase + '-released', self.released(phase + '-closed'))
        self.volume = None

    def verify_source(self, header_digests):
        case = self.case
        case.check('original-headers-preserved', self.lifecycle_header_digests('after-payload') == header_digests)
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def exercise(self):
        case = self.case
        parameters = case.recipe['parameters']
        filesystem_option = parameters.get('filesystem_option')
        _, default_filesystem = ROUTES[self.identity.host_id]
        identifier = case.recipe['id']
        assigned = parameters.get('assigned_partition', False)
        inner = filesystem_option or default_filesystem
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, self.archive)))
        self.prepare_mount_observation()
        secret = secrets.token_urlsafe(24).encode('ascii')
        header_digests = self.create_vault(secret)
        original_fs = original_cluster = None
        for phase in ('write', 'append', 'verify'):
            mount, original_fs = self.open_phase(phase, secret, original_fs)
            if identifier == 'Y02' or (assigned and inner == 'hammer2'):
                cluster = self.hammer2_cluster(phase)
                case.add_evidence(phase + '-hammer2-data', {'cluster_uuid': cluster, 'filesystem_uuid': original_fs['id']})
                case.check(phase + '-hammer2-data-cluster-stable', mount['source'].endswith('@DATA')
                           and original_cluster in (None, cluster) and self.probe.read_mount(self.mountpoint) == mount)
                original_cluster = cluster
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, 'veracrypt-namespace', inner_filesystem=inner)
            if identifier == 'V01' and phase == 'verify':
                synthetic = (self.freebsd_filesystem in FREEBSD_FUSE_FILESYSTEMS
                             or self.dragonfly_filesystem in {'ntfs', 'exfat'} or self.openbsd_filesystem in OPENBSD_EXCHANGE_TOOLS)
                file_modes = (0o100600, 0o100700) if synthetic else (0o100600,)
                verify_bsd_vault_access(self, mount, payloads, file_modes=file_modes)
            self.close_phase(phase, mount)
        self.verify_source(header_digests)


def bsd_veracrypt_lifecycle_case(case, inputs, identity, state, archive, owner):
    filesystem = case.recipe['parameters'].get('filesystem_option')
    recipe = bsd_veracrypt_lifecycle_recipe(identity.host_id, case.recipe['id'], filesystem=filesystem)
    admit_bsd_veracrypt_case(case, identity, owner, recipe)
    try:
        python = openbsd_python() if identity.system == 'OpenBSD' else administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    lifecycle = BSDVeraCryptLifecycle(case, inputs, identity, state, owner)
    lifecycle.archive, lifecycle.package, lifecycle.admin = archive, state, python
    if identity.system == 'OpenBSD' and filesystem in OPENBSD_EXCHANGE_TOOLS:
        require_openbsd_exchange_tools(case, filesystem)
        lifecycle.openbsd_filesystem = filesystem
    if identity.system == 'DragonFly':
        lifecycle.dragonfly_filesystem = filesystem
        if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
            require_dragonfly_fuse_tools(case, filesystem)
    if identity.system == 'FreeBSD' and filesystem in FREEBSD_MD_FILESYSTEM_MOUNTS:
        if filesystem == 'ext4':
            require_freebsd_ext4_tools(case)
        elif filesystem == 'hammer2':
            require_freebsd_hammer2_tools(case)
        elif filesystem == 'zfs':
            require_freebsd_zfs_tools(case)
        else:
            try:
                formatter, mounter = FREEBSD_FUSE_BACKINGS[filesystem]
                for tool in (formatter[0], mounter, '/usr/sbin/diskinfo'):
                    administrator_file(tool)
            except (OSError, ValueError):
                case.block('setup', {'capability': 'native-freebsd-' + filesystem + '-tools'})
        lifecycle.freebsd_filesystem = filesystem
    lifecycle.run()
