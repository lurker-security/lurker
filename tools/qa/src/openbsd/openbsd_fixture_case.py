"""Use an OpenBSD CRYPTO fixture through the native login-user case."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, require_openbsd_exchange_tools
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from .openbsd_mount import administrator_mount_source
from .openbsd_storage_fixture import OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE, administrator_openbsd_fixture_source
from lurker_lab.suites.storage.storage_fixture_case import StorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class OpenBSDStorageFixture(StorageFixture):
    def __init__(self, case, inputs, identity, environment, owner, *, after_reboot=False):
        identifier = case.recipe['id']
        filesystem = case.recipe['parameters'].get('filesystem_option') if identifier == 'V01' else None
        expected = (desktop_storage_recipe('openbsd') if identifier == 'S06'
                    else storage_case_recipe('openbsd', identifier, filesystem=filesystem))
        if (identity.host_id != 'openbsd' or identity.system != 'OpenBSD' or platform.system() != 'OpenBSD'
                or platform.machine() != 'amd64' or identity.sudo != '/usr/local/bin/sudo'
                or not 0 < os.getuid() == os.geteuid() == identity.uid or case.status != 'PASS' or case.retained
                or identifier not in {'S03', 'S04', 'S06', 'R01', 'R04', 'R06', 'V01', 'V04', 'V05', 'V06', 'V08', 'V09', 'V10'}
                or case.recipe != expected
                or case.planned['key'] != expected['key'] or not isinstance(owner, dict)
                or owner.get('host_id') != 'openbsd' or owner.get('uid') != identity.uid
                or owner.get('machine') != identity.machine
                or (owner.get('boot') != identity.boot and identifier != 'V10')
                or (after_reboot and (identifier != 'V10' or owner.get('boot') == identity.boot))):
            raise ValueError('OpenBSD storage fixture requires its native assigned login and recipe')
        case.guard()
        root_path(identity.sudo, single=True)
        if filesystem in OPENBSD_EXCHANGE_TOOLS:
            require_openbsd_exchange_tools(case, filesystem)
        self.case, self.inputs, self.identity = case, inputs, identity
        self.environment, self.owner = dict(environment), load_json(json_bytes(owner))
        self.filesystem = filesystem or 'ufs2'
        self.transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        self.configured_close = expected['id'] == 'R04'
        self.allow_reboot = identifier == 'V10'
        self.observation_prefix = 'reboot-' if after_reboot else ''
        self.python = administrator_python()
        self.base, self.scope = OPENBSD_FIXTURE_BASE, OPENBSD_FIXTURE_SCOPE
        self.sequence, self.claim, self.state, self.uncertain = 0, None, None, False
        self.mount_probes, self.observed_mount = 0, None
        _, probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        probe.openbsd_authority = self.observe_mount_as_administrator
        self.probe = probe

    def source_program(self):
        return administrator_openbsd_fixture_source(configured_close=self.configured_close, filesystem=self.filesystem,
                                                    allow_reboot=self.allow_reboot)

    def observe_mount_as_administrator(self, path):
        if self.claim is None or path != self.claim['mountpoint']:
            raise ValueError('OpenBSD administrator mount observer requires the original fixture mountpoint')
        self.mount_probes += 1
        program = administrator_mount_source(allow_confirmed_reboot=self.allow_reboot)
        argv = [self.identity.sudo, '-n', self.python, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': self.owner, 'path': path}
        label = f'{self.observation_prefix}storage-openbsd-fsid-{self.mount_probes}'
        result = self.case.operation(label, argv, self.case.work, self.environment,
                                     timeout_seconds=30, control_input=json_bytes(request))
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise StorageFixtureFailure(result)
        return load_json(bounded_regular_file(result['log'], 65536))

    def request_extra(self, action):
        if not action.startswith('observe-open-'):
            return {}
        if self.claim is None or self.state is None or self.state['status'] != 'closed':
            raise ValueError('OpenBSD mount observation requires its original closed fixture')
        try:
            path = self.claim['mountpoint']
            descriptor = open_mount_directory(path)
            try:
                self.observed_mount = self.probe.identity(path, descriptor)
            finally:
                os.close(descriptor)
        except BaseException:
            self.uncertain = True
            raise
        return {'expected_mount': self.observed_mount}

    def validate_response(self, action, value):
        state = value['state']
        required = {'schema', 'status', 'next_phase', 'sequence', 'pending_action', 'original_filesystem', 'current_chain'}
        optional = {'release'}
        if self.allow_reboot:
            required.add('boot')
            optional.update({'reboot_from', 'reboot_after'})
        if (value['claim'].get('configured_close') is not self.configured_close
                or value['claim'].get('filesystem', 'ufs2') != self.filesystem
                or value['claim'].get('reboot', False) is not self.allow_reboot
                or not required <= set(state) <= required | optional
                or type(state['schema']) is not int or state['schema'] != 1
                or type(state['sequence']) is not int or not 1 <= state['sequence'] < 1000000):
            raise ValueError('OpenBSD fixture changed its configured close policy or native state')
        if action != 'inspect' and (state['pending_action'] is not None
                or state['sequence'] != (1 if self.state is None else self.state['sequence'] + 1)):
            raise ValueError('OpenBSD fixture did not finish the original operation')
        if action.startswith('observe-open-'):
            chain = state['current_chain']
            if not isinstance(chain, dict) or chain.get('mount') != self.observed_mount:
                raise ValueError('OpenBSD native fixture differs from the held caller mount')
