"""Control the installed DragonFly LUKS1 fixture from the assigned login."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe
from .dragonfly_luks1_chain import dragonfly_chain_matches
from .dragonfly_mount import DRAGONFLY_FIXTURE_BASE, administrator_dragonfly_mount_source
from .dragonfly_storage_fixture import DRAGONFLY_FIXTURE_SCOPE, administrator_dragonfly_fixture_source
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_fixture_case import StorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class DragonFlyStorageFixture(StorageFixture):
    luks_format = 'luks1'

    def __init__(self, case, inputs, identity, environment, owner, *, after_reboot=False):
        identifier = case.recipe['id']
        if identifier == 'S06':
            expected = desktop_storage_recipe('dragonflybsd')
        elif identifier == 'V09':
            profile = case.recipe['parameters']['profile']
            expected = storage_case_recipe('dragonflybsd', identifier, backend=profile['backend'],
                                           credential=profile['credential'], cipher=profile['cipher'])
        else:
            expected = storage_case_recipe('dragonflybsd', identifier, filesystem=case.recipe['parameters'].get('filesystem_option'))
        if (identity.host_id != 'dragonflybsd' or identity.system != 'DragonFly' or platform.system() != 'DragonFly'
                or platform.machine() != 'x86_64' or identity.sudo != '/usr/local/bin/sudo'
                or not 0 < os.getuid() == os.geteuid() == identity.uid or case.status != 'PASS' or case.retained
                or identifier not in {'S03', 'S04', 'S06', 'R01', 'R04', 'R06', 'R07', 'R08', 'V01', 'V04', 'V05', 'V06', 'V08', 'V09', 'V10', 'Y01'}
                or case.recipe != expected
                or case.planned['key'] != expected['key'] or not isinstance(owner, dict)
                or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
                or owner.get('machine') != identity.machine
                or (owner.get('boot') != identity.boot and identifier != 'V10')
                or (after_reboot and (identifier != 'V10' or owner.get('boot') == identity.boot))):
            raise ValueError('DragonFly storage fixture requires its assigned login and recipe')
        case.guard()
        sudo = str(root_path(identity.sudo, single=True))
        self.observation_prefix = 'reboot-' if after_reboot else ''
        targets = case.operation(self.observation_prefix + 'dragonfly-mapper-targets', [sudo, '-n', '--', '/sbin/dmsetup', 'targets'],
                                 case.work, environment, timeout_seconds=30)
        if targets['status'] != 'completed' or case.retained:
            check = ('original-reboot-resources-released' if after_reboot else
                     'options-file-fixture-ready' if expected['id'] == 'V08' else 'source-parent-admitted')
            case.check(check, False, failure_reason='timeout')
        state = Path(targets['log']).read_text().splitlines()
        observed = {line.split()[0] for line in state if line.strip()}
        case.add_evidence(self.observation_prefix + 'dragonfly-mapper-readiness', {'targets': sorted(observed & {'crypt', 'linear'})})
        if targets['exit'] != 0 or not {'crypt', 'linear'} <= observed:
            case.block('setup', {'capability': 'dragonfly.device-mapper-targets', 'problem': 'crypt-or-linear-target-unavailable'})
        self.case, self.inputs, self.identity = case, inputs, identity
        self.environment, self.owner = dict(environment), load_json(json_bytes(owner))
        self.transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        self.configured_close = expected['id'] == 'R04'
        self.allow_reboot = identifier == 'V10'
        self.profile_cipher = expected['parameters']['profile']['cipher']
        self.filesystem = expected['parameters']['profile']['filesystem']
        self.base, self.scope = DRAGONFLY_FIXTURE_BASE, DRAGONFLY_FIXTURE_SCOPE
        self.python = administrator_python()
        self.sequence, self.claim, self.state, self.uncertain = 0, None, None, False
        self.mount_observations, self.observed_mount = 0, None
        _, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        self.probe.dragonfly_authority = self.observe_mount_as_administrator

    def source_program(self):
        return administrator_dragonfly_fixture_source(configured_close=self.configured_close, profile_cipher=self.profile_cipher,
                                                      filesystem=self.filesystem, allow_reboot=self.allow_reboot)

    def observe_mount_as_administrator(self, path):
        if self.claim is None or path != self.claim['mountpoint']:
            raise ValueError('DragonFly native mount observation requires the original fixture target')
        self.mount_observations += 1
        program = administrator_dragonfly_mount_source(filesystem=self.filesystem, allow_confirmed_reboot=self.allow_reboot)
        argv = [self.identity.sudo, '-n', '--', self.python, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': self.owner, 'transaction': self.transaction, 'path': path}
        label = f'{self.observation_prefix}storage-dragonfly-fsid-{self.mount_observations}'
        result = self.case.operation(label, argv, self.case.work,
                                     self.environment, timeout_seconds=30, control_input=json_bytes(request))
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise StorageFixtureFailure(result)
        return load_json(bounded_regular_file(result['log'], 65536))

    def request_extra(self, action):
        if not action.startswith('observe-open-'):
            return {}
        if self.claim is None or self.state is None or self.state['status'] != 'closed':
            raise ValueError('DragonFly native open observation requires its closed fixture')
        try:
            self.observed_mount = self.probe.read_mount(self.claim['mountpoint'])
        except StorageFixtureFailure:
            self.uncertain = True
            raise
        except (OSError, ValueError) as error:
            self.uncertain = True
            self.case.add_evidence(f'dragonfly-{action}-error', {'problem': str(error)})
            raise StorageFixtureFailure({}) from error
        return {'expected_mount': self.observed_mount}

    def validate_response(self, action, value):
        claim, state = value['claim'], value['state']
        if (claim.get('configured_close') is not self.configured_close or claim.get('luks_format') != 'luks1'
                or claim.get('profile_cipher', 'aes') != self.profile_cipher
                or claim.get('filesystem', 'ufs1') != self.filesystem
                or claim.get('reboot', False) is not self.allow_reboot
                or self.allow_reboot and not isinstance(state.get('boot'), str)
                or type(state.get('sequence')) is not int or not 1 <= state['sequence'] < 1000000):
            raise ValueError('DragonFly fixture changed its close policy or native state')
        if action != 'inspect' and (state['pending_action'] is not None
                                   or state['sequence'] != (1 if self.state is None else self.state['sequence'] + 1)):
            raise ValueError('DragonFly fixture did not finish its original operation')
        if action.startswith('observe-open-'):
            chain = state['current_chain']
            if not dragonfly_chain_matches(chain, claim, self.identity.boot) or chain['mount'] != self.observed_mount:
                raise ValueError('DragonFly native source chain differs from the held caller mount')
