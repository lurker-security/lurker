"""Own the login user's closed Apple image and empty V08 mountpoint."""

import os
from pathlib import Path

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.directories.directory_preferences import case_sessions
from lurker_lab.suites.interfaces.private_cleanup import grant_directories
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from .macos_guardian_evidence import registry_sessions
from .macos_image_case import HDIUTIL, image_identity
from .macos_image_evidence import disk_image_encryption
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_smoke import storage_leaf_matches


class MacOptionFixture:
    def __init__(self, case, inputs, identity, environment, owner):
        self.case, self.inputs, self.identity, self.environment = case, inputs, identity, environment
        self.root = case.work / 'payload'
        self.source = self.root / 'source/image'
        self.point = self.root / 'mount'
        self.directory = self.root / 'options/invalid-directory'
        self.uncertain = False
        self.bound = self.baseline = None
        self.sequence = 0

    def resources(self, *, cleanup=False):
        self.sequence += 1
        label = 'option-mounts-' + str(self.sequence)
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, ['/sbin/mount'], self.case.work, self.environment, timeout_seconds=30)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('Mac option mount inventory is unavailable')
        table = sorted(Path(result['log']).read_text().splitlines())
        if not table or case_sessions(self.directory, self.point) or case_sessions(self.source, self.point):
            raise ValueError('Mac option fixture has an unexpected directory session or no mount table')
        _, disks = capture_storage(self.case, self.inputs, self.identity, self.environment, label + '-disks', cleanup=cleanup)
        if disks.get('valid') is not True:
            raise ValueError('Mac option disk inventory is unavailable')
        return table, registry_sessions(), disks

    def call(self, action):
        if action == 'prepare':
            grant_directories(self.case, 'payload')
            self.source.parent.mkdir(mode=0o700)
            self.point.mkdir(mode=0o700)
            self.baseline = self.resources()
            self.claim = {'image': str(self.source), 'source': None,
                          'source_parent': str(self.source.parent), 'mountpoint': str(self.point),
                          'source_parent_identity': mount_root_metadata(self.source.parent.lstat()),
                          'mountpoint_identity': mount_root_metadata(self.point.lstat())}
            return {'claim': self.claim}
        if action == 'bind-source':
            self.bound = image_identity(self.source, self.identity.uid)
            result = self.case.operation('options-image-encryption', [HDIUTIL, 'isencrypted', '-plist', str(self.source)],
                                         self.case.work, self.environment, timeout_seconds=30)
            if (result['status'] != 'completed' or result['exit'] != 0 or self.case.retained
                    or not disk_image_encryption(Path(result['log']).read_bytes())):
                raise ValueError('V08 needs the original encrypted Apple image')
            self.claim = self.claim | {'source': storage_source_record(self.source.lstat())}
            if self.claim['source']['bytes'] > 544 * 1024**2:
                raise ValueError('Apple image exceeds its V08 fixture limit')
            self.case.add_evidence('options-apple-image', self.claim)
        if action not in {'bind-source', 'verify-closed'} or not self.closed():
            raise ValueError('Mac option fixture lost its original image, empty directory or native inventory')
        return {'claim': self.claim, 'state': {'status': 'closed', 'next_phase': 0}}

    def closed(self, *, cleanup=False):
        if (self.baseline != self.resources(cleanup=cleanup)
                or not storage_leaf_matches(str(self.point), self.claim['mountpoint_identity'], os.getuid(), os.getgid())):
            return False
        parent = self.claim['source_parent_identity']
        if self.bound is None:
            # Create can fail before an image exists. Only release the original empty grant.
            return (cleanup and self.claim['source'] is None
                    and storage_leaf_matches(str(self.source.parent), parent, os.getuid(), os.getgid()))
        return (mount_root_metadata(self.source.parent.lstat()) == parent
                and list(self.source.parent.iterdir()) == [self.source]
                and image_identity(self.source, self.identity.uid) == self.bound
                and self.claim['source'] == storage_source_record(self.source.lstat()))

    def cleanup(self, before):
        case = self.case
        clean = False
        try:
            if not case.retained and not self.uncertain and self.closed(cleanup=True):
                clean = self.baseline[2] == before
        except (OSError, ValueError, KeyError, AttributeError) as error:
            case.add_evidence('options-release-error', {'problem': str(error)})
        case.cleanup = 'clean' if clean else 'retained'
        if not clean and not case.retained:
            case.retained.append({'kind': 'macos-option-fixture', 'operation': str(case.work), 'reason': 'protocol'})
        return {'clean': clean, 'inventory_restored': clean}
