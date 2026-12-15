"""Run the installed VeraCrypt lifecycle on an assigned DragonFly partition."""

from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import BSDVeraCryptLifecycle, bsd_veracrypt_lifecycle_recipe
from lurker_lab.suites.bundles import load_json
from .dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE, dragonfly_veracrypt_mapper
from .dragonfly_partition import dragonfly_device_node
from .dragonfly_partition_guard import administrator_dragonfly_partition_source
from .dragonfly_plain_fuse import require_dragonfly_fuse_tools
from lurker_lab.suites.packages.pkg_program import administrator_python


class DragonFlyVeraCryptPartition(BSDVeraCryptLifecycle):
    def observe_partition(self, action, label, *, mapper=None, cleanup=False):
        request = {'schema': 1, 'action': action, 'lock': self.owner, 'assignment': self.assignment,
                   'partition': self.partition, 'mapper': mapper}
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', administrator_dragonfly_partition_source()]
        observation = load_json(self.native(label + '-device', argv, cleanup=cleanup, control_input=json_bytes(request)))
        self.case.add_evidence(label + '-partition', observation)
        if (set(observation) != {'partition', 'mapper', 'header_digests'}
                or self.partition is not None and observation['partition'] != self.partition):
            raise ValueError('the device observer did not prove the original assigned partition')
        return observation

    def source_record(self, *, links=1):
        if (links != 1 or self.source != Path(self.partition['source'])
                or dragonfly_device_node(self.source) != self.partition['node']):
            raise ValueError('the original DragonFly partition device node changed')
        return self.partition | {'links': 1}

    def create_source(self, secret, filesystem_option):
        if filesystem_option != self.dragonfly_filesystem:
            raise ValueError('DragonFly VeraCrypt requires the assigned partition filesystem')
        options = ['--filesystem', filesystem_option] if filesystem_option is not None else []
        return self.terminal('create', 'create', ['--cipher', 'aes', *options, '--force', self.source], secret)

    def terminal(self, label, action, operands, secret, *, backend='veracrypt'):
        self.observe_partition('idle', label + '-before-command')
        return super().terminal(label, action, operands, secret, backend=backend)

    def observe(self, label, *, cleanup=False, alias=None):
        volume = super().observe(label, cleanup=cleanup, alias=alias)
        mapper = Path(dragonfly_veracrypt_mapper(volume['source'], self.dragonfly_filesystem)).name
        facts = self.observe_partition('mapped', label, cleanup=cleanup, mapper=mapper)['mapper']
        if facts['name'] != mapper or facts['device'] != self.partition['node']['rdev']:
            raise ValueError('the mounted DragonFly vault no longer uses the assigned partition')
        return volume

    def released(self, label, *, cleanup=False):
        if not super().released(label, cleanup=cleanup):
            return False
        self.observe_partition('idle', label, cleanup=cleanup)
        return True

    def lifecycle_header_digests(self, label):
        return self.observe_partition('headers', label)['header_digests']


def dragonfly_partition_case(case, inputs, identity, state, archive, owner, assignments):
    filesystem = case.recipe['parameters'].get('filesystem_option')
    recipe = bsd_veracrypt_lifecycle_recipe('dragonflybsd', case.recipe['id'], filesystem=filesystem, assigned=True)
    admit_bsd_veracrypt_case(case, identity, owner, recipe)
    selected = [device for device in assignments if device['kind'] == 'guest-disk'
                and device['transport'] == 'ata' and 'partition_uuid' in device]
    if len(selected) != 1:
        case.block('device', {'capability': 'assigned-dragonfly-ata-gpt-partition', 'assignments': len(selected)})
    try:
        admin = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        require_dragonfly_fuse_tools(case, filesystem)
    lifecycle = DragonFlyVeraCryptPartition(case, inputs, identity, state, owner)
    lifecycle.archive, lifecycle.package, lifecycle.admin = archive, state, admin
    lifecycle.dragonfly_filesystem = filesystem
    lifecycle.assignment, lifecycle.partition = selected[0], None
    try:
        lifecycle.partition = lifecycle.observe_partition('admit', 'assigned-partition')['partition']
    except (OSError, ValueError):
        if not case.retained:
            case.block('device', {'capability': 'verified-idle-dragonfly-gpt-partition'})
        case.check('assigned-partition-admitted', False, failure_reason='timeout')
    lifecycle.source = Path(lifecycle.partition['source'])
    case.check('assigned-partition-admitted', True)
    lifecycle.run()
