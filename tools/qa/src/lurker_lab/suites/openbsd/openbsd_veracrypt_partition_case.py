"""Run the installed OpenBSD VeraCrypt workload on an assigned GPT partition."""

from pathlib import Path

from lurker_lab.common.records import json_bytes

from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import BSDVeraCryptLifecycle, bsd_veracrypt_lifecycle_recipe
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, require_openbsd_exchange_tools
from .openbsd_gpt_partition import administrator_openbsd_gpt_partition_source, openbsd_partition_assignment
from lurker_lab.common.openbsd_guard import administrator_python


class OpenBSDVeraCryptPartition(BSDVeraCryptLifecycle):
    def observe_partition(self, action, label, *, cleanup=False):
        request = {'schema': 1, 'action': action, 'lock': self.owner, 'assignment': self.assignment}
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', administrator_openbsd_gpt_partition_source()]
        result = load_json(self.native(label + '-gpt-partition', argv, cleanup=cleanup, control_input=json_bytes(request)))
        expected = {'partition', 'headers'} if action == 'headers' else {'partition'}
        if set(result) != expected or (self.partition is not None and result['partition'] != self.partition):
            raise ValueError('OpenBSD VeraCrypt no longer uses its original assigned GPT partition')
        return result

    def source_record(self, *, links=1):
        if links != 1 or self.source != Path(self.partition['source']):
            raise ValueError('OpenBSD VeraCrypt requires its original single partition source')
        return self.partition

    def create_source(self, secret, filesystem_option):
        options = ['--filesystem', self.openbsd_filesystem]
        return self.terminal('create', 'create', ['--cipher', 'aes', *options, '--force', self.source], secret)

    def terminal(self, label, action, operands, secret, *, backend='veracrypt'):
        partition = self.observe_partition('idle', label + '-before-command')
        self.case.add_evidence(label + '-assigned-partition', partition)
        return super().terminal(label, action, operands, secret, backend=backend)

    def observe(self, label, *, cleanup=False, alias=None):
        partition = self.observe_partition('identity', label, cleanup=cleanup)['partition']
        volume = super().observe(label, cleanup=cleanup, alias=alias)
        if self.observe_partition('identity', label + '-after-provider', cleanup=cleanup)['partition'] != partition:
            raise ValueError('OpenBSD VeraCrypt partition changed during the mounted observation')
        return volume | {'partition': partition}

    def released(self, label, *, cleanup=False):
        if not super().released(label, cleanup=cleanup):
            return False
        self.observe_partition('idle', label + '-released', cleanup=cleanup)
        return True

    def lifecycle_header_digests(self, label):
        header_digests = self.observe_partition('headers', label)['headers']
        self.case.add_evidence(label + '-header-digests', header_digests)
        return header_digests


def openbsd_veracrypt_partition_case(case, inputs, identity, state, archive, owner, assignments):
    filesystem = case.recipe['parameters'].get('filesystem_option')
    recipe = bsd_veracrypt_lifecycle_recipe('openbsd', filesystem=filesystem, assigned=True)
    if case.plan['schema'] == 3:
        recipe = with_file_prerequisite(recipe)
    admit_bsd_veracrypt_case(case, identity, owner, recipe)
    devices = [disk for disk in assignments if disk['kind'] == 'guest-disk' and 'partition_uuid' in disk]
    if len(devices) != 1 or not openbsd_partition_assignment(devices[0]):
        case.block('device', {'capability': 'one-assigned-openbsd-scsi-gpt-partition', 'assignments': len(devices)})
    try:
        admin = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    if filesystem in OPENBSD_EXCHANGE_TOOLS:
        require_openbsd_exchange_tools(case, filesystem)
    lifecycle = OpenBSDVeraCryptPartition(case, inputs, identity, state, owner)
    lifecycle.archive, lifecycle.package, lifecycle.admin = archive, state, admin
    lifecycle.openbsd_filesystem = filesystem or 'ufs2'
    lifecycle.assignment, lifecycle.partition = devices[0], None
    try:
        lifecycle.partition = lifecycle.observe_partition('idle', 'assigned-partition')['partition']
    except (OSError, ValueError):
        if not case.retained:
            case.block('device', {'capability': 'verified-idle-openbsd-scsi-gpt-partition'})
        case.check('assigned-partition-admitted', False, failure_reason='timeout')
    if lifecycle.partition['sector_bytes'] != 512:
        case.block('device', {'capability': 'openbsd-veracrypt-512-byte-sectors',
                              'sector_bytes': lifecycle.partition['sector_bytes']})
    lifecycle.source = Path(lifecycle.partition['source'])
    case.add_evidence('assigned-partition-identity', lifecycle.partition)
    case.check('assigned-partition-admitted', True)
    lifecycle.run()
