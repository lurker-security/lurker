"""Qualify the installed Mac CLI on a disposable virtual data partition."""

import os
from pathlib import Path
import stat

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_image_case import DISKUTIL, HDIUTIL, MacImageLifecycle, admit_image_case, image_identity
from .macos_image_evidence import apfs_volume, disk_image_encryption, image_topology, mounted_volume
from .macos_keyfile_case import ENGINE, MacVeraCryptKeyfile
from .macos_partition_evidence import (PARTITION_IMAGE_BYTES, macos_partition_details, macos_partition_headers,
                                       macos_partition_image, macos_partition_node, macos_partition_only)
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .macos_veracrypt_evidence import mounted_dos_volume
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.veracrypt_listing import expected_veracrypt_profile


OPERATION = 'macos-partition-storage'
FILESYSTEMS = {'apfs': 'apfs', 'veracrypt': 'exfat'}


def macos_partition_storage_recipe(backend):
    if backend not in FILESYSTEMS:
        raise ValueError('Mac V01 partition storage requires the native APFS or VeraCrypt backend')
    filesystem = FILESYSTEMS[backend]
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'pinned-inputs-match',
                                          'virtual-data-partition-admitted', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('created-partition-closed')))
    checks.extend(check | {'id': check['id'].removesuffix('-detached') + '-partition-closed'}
                  if check['id'].endswith('-detached') else check
                  for check in macos_storage_assertions(filesystem=filesystem))
    if backend == 'veracrypt':
        checks.append(assertion('original-headers-preserved'))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'cleanup-complete'))
    return with_file_prerequisite({'schema': 1, 'key': f'macos/V01/{backend}/{filesystem}/inner/device/mixed/cli/passphrase/aes/default',
            'id': 'V01', 'host': 'macos', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 2400, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-virtual-gpt-partition',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'volume_encrypted': backend == 'apfs',
                           'inputs': storage_sources()}, 'assertions': checks})


class MacVirtualPartition(MacImageLifecycle):
    """Create and identify the private GPT fixture for V01 and M06."""

    def observe_partition(self, label, content, *, current=None, cleanup=False, mounted_at=None):
        if not self.source_unchanged():
            raise ValueError('Mac data partition lost its original private image')
        if current is None:
            current = self.inventory(label + '-inventory', cleanup=cleanup)
        topology = macos_partition_image(current, self.before, self.source, mounted_at=mounted_at)
        whole = self.native(label + '-whole', [DISKUTIL, 'info', '-plist', '/dev/' + topology['whole']], cleanup=cleanup)
        part = self.native(label + '-part', [DISKUTIL, 'info', '-plist', '/dev/' + topology['partition']], cleanup=cleanup)
        partition = macos_partition_details(topology, whole, part, content=content, mounted_at=mounted_at)
        node = macos_partition_node(partition['source'])
        if not self.source_unchanged():
            raise ValueError('Mac data partition image changed during the native observation')
        return partition | {'node': node}

    def mounts(self, label, *, cleanup=False):
        return sorted(self.native(label, ['/sbin/mount'], cleanup=cleanup).splitlines())

    def prepare_partition(self, *, seed=None):
        options = ['-srcfolder', str(seed), '-format', 'UDRW'] if seed is not None else []
        self.native('create-fixture-image', [HDIUTIL, 'create', '-size', str(PARTITION_IMAGE_BYTES // 1024**2) + 'm',
                                             '-layout', 'GPTSPUD', '-fs', 'HFS+', '-volname', 'LurkerQA',
                                             '-nospotlight', *options, str(self.source)])
        descriptor = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.identity.uid or info.st_nlink != 1:
                raise ValueError('Mac device test requires a new login-owned regular image')
            os.fchmod(descriptor, 0o600)
            if image_identity(self.source, self.identity.uid) != (info.st_dev, info.st_ino):
                raise ValueError('Mac partition image changed before attachment')
            self.source_identity = info.st_dev, info.st_ino
        finally:
            os.close(descriptor)
        if disk_image_encryption(self.native('fixture-encryption', [HDIUTIL, 'isencrypted', '-plist', str(self.source)])):
            raise ValueError('Mac device test requires a plain outer image')
        if self.inventory('before-fixture-attach') != self.before:
            raise ValueError('Mac disk inventory changed before fixture attachment')
        self.native('attach-fixture-image', [HDIUTIL, 'attach', '-nomount', '-plist', str(self.source)])
        current = self.inventory('admit-virtual-partition-inventory')
        self.partition = self.observe_partition('admit-virtual-partition', 'Apple_HFS', current=current)
        if not macos_partition_only(current, self.before, self.partition):
            raise ValueError('Mac device test requires an isolated virtual GPT disk')
        self.case.add_evidence('virtual-partition', self.partition)
        self.case.check('virtual-data-partition-admitted', True)


class MacPartitionStorage(MacVirtualPartition):
    listing = MacVeraCryptKeyfile.listing

    def __init__(self, case, inputs, state, identity, owner, archive):
        super().__init__(case, inputs, state, case.recipe['parameters']['backend'])
        self.filesystem = case.recipe['parameters']['filesystem']
        self.identity, self.owner, self.package, self.archive = identity, owner, state, archive
        self.sudo = identity.sudo
        self.mountpoint = str(self.source.parent / 'plain/mount')
        self.partition = self.apfs_uuid = self.idle_inventory = self.baseline = self.idle_mounts = None
        self.closing = False
        try:
            self.admin = administrator_python()
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-mac-administrator-python'})
        if self.backend == 'veracrypt':
            self.engine = Path(self.binary).parents[2] / ENGINE
            self.engine_sha256 = state['installed']['files'][ENGINE]['sha256']

    def observe_apfs(self, label, current, *, locked, cleanup):
        topo = image_topology(current, self.before, str(self.source))
        if (topo['store'] != self.partition['partition'] or topo['carrier'] != '/dev/' + self.partition['whole']
                or not macos_partition_only(current, self.before, self.partition, topo['container'], topo['volume'])):
            raise ValueError('Mac APFS container uses a different test partition')
        packet = self.native(label + '-apfs', [DISKUTIL, 'apfs', 'list', '-plist', topo['container']], cleanup=cleanup)
        volume = apfs_volume(packet, topo, encrypted=True, locked=locked)
        if locked:
            if topo['mount'] is not None:
                raise ValueError('Mac APFS volume reports a mount after lock')
            return topo | volume
        info = self.native(label + '-mount-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
        return mounted_volume(info, topo, volume, self.mountpoint)

    def observe(self, label, *, cleanup=False):
        current = self.inventory(label + '-current', cleanup=cleanup)
        if self.backend == 'apfs':
            volume = self.observe_apfs(label, current, locked=False, cleanup=cleanup)
            volume['device'] = volume['volume']
        else:
            source = self.partition['source']
            listing = self.listing(label + '-engine', cleanup=cleanup, profile_source=source)
            info = self.native(label + '-mount-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
            volume = mounted_dos_volume(listing, self.baseline, source, self.mountpoint, info, include_uuid=True)
            devices = {volume['device'], volume['parent']}
            if (devices & set(self.idle_inventory['disks']['all'])
                    or not macos_partition_only(current, self.before, self.partition, *devices)):
                raise ValueError('Mac VeraCrypt plaintext device overlaps the original disk inventory')
            session, = [row for row in listing if row['source'] == source]
            if session.get('profile') != expected_veracrypt_profile('aes'):
                raise ValueError('Mac VeraCrypt engine did not report the original AES volume profile')
            # The authenticated VeraCrypt provider can appear as a second image.
            provider = [item for item in current['images'] if item not in self.idle_inventory['images']
                        and any(row['device'] == session['device'] for row in item['devices'])]
            if len(provider) > 1 or any(row['device'].removeprefix('/dev/') not in devices
                                       for item in provider for row in item['devices']):
                raise ValueError('Mac VeraCrypt provider has ambiguous attachment devices')
            current = current | {'images': [item for item in current['images'] if item not in provider]}
        if self.observe_partition(label, self.partition['content'], current=current, cleanup=cleanup) != self.partition:
            raise ValueError('Mac storage mount uses a different assigned partition')
        self.case.add_evidence(label + '-identity', volume)
        return volume

    def closed(self, label, *, cleanup=False):
        current = self.inventory(label + '-closed-inventory', cleanup=cleanup)
        partition = self.observe_partition(label, self.partition['content'], current=current, cleanup=cleanup)
        if partition != self.partition or mount_root_metadata(Path(self.mountpoint).lstat()) != self.underlay:
            return False
        if self.backend == 'apfs':
            return self.observe_apfs(label, current, locked=True, cleanup=cleanup)['uuid'] == self.apfs_uuid
        return (current == self.idle_inventory and macos_partition_only(current, self.before, partition)
                and self.listing(label + '-engine', cleanup=cleanup) == self.baseline
                and self.mounts(label + '-mounts', cleanup=cleanup) == self.idle_mounts)

    def reattach_closed_apfs(self, label):
        if self.backend != 'apfs' or not self.detached(label + '-after-close'):
            return
        if (not self.source_unchanged()
                or mount_root_metadata(Path(self.mountpoint).lstat()) != self.underlay):
            raise ValueError('closed APFS partition lost its original fixture')
        self.native(label + '-reattach-image', [HDIUTIL, 'attach', '-nomount', '-plist', str(self.source)])
        partition = self.observe_partition(label + '-reattached-partition', 'Apple_APFS')
        geometry = ('content', 'uuid', 'offset', 'bytes', 'sector_bytes')
        previous_siblings = [{key: value for key, value in row.items() if key != 'DeviceIdentifier'}
                             for row in self.partition['siblings']]
        current_siblings = [{key: value for key, value in row.items() if key != 'DeviceIdentifier'}
                            for row in partition['siblings']]
        if (any(partition[key] != self.partition[key] for key in geometry)
                or current_siblings != previous_siblings):
            raise ValueError('reattached image changed its original APFS data partition')
        self.partition = partition

    def exercise(self, passphrase):
        case = self.case
        self.payload_inputs = prepare_storage_case_inputs(case, self.archive)
        self.prepare_partition()
        Path(self.mountpoint).parent.mkdir(mode=0o700)
        Path(self.mountpoint).mkdir(mode=0o700)
        self.underlay = mount_root_metadata(Path(self.mountpoint).lstat())
        initial = self.partition
        if self.backend == 'veracrypt':
            self.baseline = self.listing('initial-engine')
            self.idle_mounts = self.mounts('initial-mounts')
            if any(row['source'] == initial['source'] or row.get('mount') == self.mountpoint for row in self.baseline):
                raise ValueError('Mac VeraCrypt fixture already has a session')
        current = self.inventory('before-device-create-inventory')
        if (self.observe_partition('before-device-create', 'Apple_HFS', current=current) != initial
                or not macos_partition_only(current, self.before, initial)):
            raise ValueError('Mac data partition changed before create')
        self.terminal('create', 'create', ['--force', '--filesystem', self.filesystem, initial['source']], passphrase)
        headers = None
        if self.backend == 'apfs':
            current = self.inventory('created-encrypted-container')
            created = self.observe_partition('created-data-store', 'Apple_APFS', current=current)
            fields = ('whole', 'partition', 'source', 'offset', 'bytes', 'sector_bytes', 'siblings')
            if any(created[key] != initial[key] for key in fields) or created['node'][2] != initial['node'][2]:
                raise ValueError('Mac APFS creation changed the original data extent or sibling partition')
            self.partition = created
            self.apfs_uuid = self.observe_apfs('created-locked', current, locked=True, cleanup=False)['uuid']
        else:
            self.idle_inventory = self.inventory('created-closed-partition')
        case.check('created-partition-closed', self.closed('created'))
        if self.backend == 'veracrypt':
            headers = macos_partition_headers(self.partition)
        compiled, probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        original = None
        for phase in PHASES:
            self.closing = False
            if not self.closed(phase + '-before-open'):
                raise ValueError('Mac data partition changed before reopen')
            self.terminal(phase, 'mount', [self.partition['source'], self.mountpoint], passphrase,
                          backend=self.backend if phase == 'write' else 'auto')
            self.volume = self.observe(phase + '-mounted')
            mount = probe.read_mount(self.mountpoint)
            identity = self.volume['uuid'], self.volume.get('permissions')
            case.check(phase + '-original-native-mount', original in (None, identity)
                       and self.apfs_uuid in (None, identity[0]) and mount['source'] == '/dev/' + self.volume['device']
                       and mount['filesystem'] == self.filesystem and mount['readonly'] is False)
            original = identity
            verify_macos_storage_workload(self, phase, mount, compiled=compiled)
            if phase == 'write':
                verify_macos_storage_workload(self, 'namespace', mount, compiled=compiled)
            if phase == 'verify':
                verify_macos_storage_access(self, mount, probe)
            case.check(phase + '-volume-before-close', self.observe(phase + '-preclose') == self.volume)
            self.closing = True
            case.command(phase + '-close-exit', self.close_arguments(), self.case.work, self.environment)
            self.volume = None
            self.reattach_closed_apfs(phase)
            case.check(phase + '-partition-closed', self.closed(phase))
        if headers is not None:
            after = macos_partition_headers(self.partition)
            case.add_evidence('original-partition-headers', {'before': headers, 'after': after})
            case.check('original-headers-preserved', after == headers)
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            current = self.inventory('fixture-before-cleanup', cleanup=True)
            if current != self.before:
                if self.volume is not None:
                    if self.closing or self.observe('cleanup-owned-volume', cleanup=True) != self.volume:
                        return {'clean': False, 'problem': 'native-device-ownership-unresolved'}
                    self.native('cleanup-close-volume', self.close_arguments(), cleanup=True)
                    if self.backend == 'apfs' and self.detached('fixture-after-close', cleanup=True):
                        if (not self.source_unchanged()
                                or mount_root_metadata(Path(self.mountpoint).lstat()) != self.underlay):
                            return {'clean': False, 'problem': 'detached-apfs-fixture-identity-changed'}
                        return cleanup_private_trees(self.case)
                if self.apfs_uuid is not None or self.idle_inventory is not None:
                    if not self.closed('cleanup', cleanup=True):
                        return {'clean': False, 'problem': 'original-device-volume-not-closed'}
                else:
                    partition = self.observe_partition('cleanup-before-create', 'Apple_HFS', current=current, cleanup=True)
                    if (self.partition not in (None, partition) or not macos_partition_only(current, self.before, partition)
                            or self.baseline is not None and self.listing('cleanup-engine', cleanup=True) != self.baseline
                            or self.idle_mounts is not None and self.mounts('cleanup-mounts', cleanup=True) != self.idle_mounts):
                        return {'clean': False, 'problem': 'fixture-partition-changed'}
                    self.partition = partition
                self.native('detach-fixture-image', [HDIUTIL, 'detach', '/dev/' + self.partition['whole']], cleanup=True)
                if self.inventory('fixture-after-cleanup', cleanup=True) != self.before:
                    return {'clean': False, 'problem': 'native-device-inventory-not-restored'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}


def macos_partition_storage_case(case, inputs, identity, state, archive, owner):
    expected = macos_partition_storage_recipe(case.recipe['parameters']['backend'])
    admit_image_case(case, identity, expected)
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac partition storage requires the active case host lock')
    MacPartitionStorage(case, inputs, state, identity, owner, archive).run()
