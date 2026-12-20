"""Connect the assigned FreeBSD case to its fixed fixture and caller mount probe."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe
from .freebsd_storage_fixture import FREEBSD_STORAGE_FIXTURE_BASE, administrator_freebsd_fixture_source
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_fixture_case import StorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe


class FreeBSDStorageFixture(StorageFixture):
    def __init__(self, case, inputs, identity, environment, owner):
        identifier = case.recipe.get('id')
        filesystem = case.recipe['parameters'].get('filesystem_option') if identifier == 'V01' else None
        expected = (desktop_storage_recipe(identity.host_id) if identifier == 'S06'
                    else storage_case_recipe(identity.host_id, identifier, filesystem=filesystem))
        self._initialize(case, inputs, identity, environment, owner, expected)
        self.observed_mount = None

        def query(argv):
            result = case.operation('compile-storage-mount-probe', argv, case.work, self.environment, timeout_seconds=120)
            if result['status'] != 'completed' or case.retained:
                raise StorageFixtureFailure(result)
            with Path(result['log']).open('rb') as stream: output = stream.read(65537)
            if len(output) > 65536:
                raise ValueError('FreeBSD mount probe compiler output exceeds its bound')
            return {'exit': result['exit'], 'stderr': output}

        self.compiled_probe = compile_mount_probe(case.work / 'storage-mount-probe', inputs.tools['cc'], query)
        self.probe = NativeMountProbe(self.compiled_probe)
        case.add_evidence('compiled-storage-mount-probe', self.compiled_probe)

    def _initialize(self, case, inputs, identity, environment, owner, expected):
        if (platform.system() != 'FreeBSD' or identity.system != 'FreeBSD' or os.geteuid() == 0
                or os.getuid() != os.geteuid() or identity.uid != os.getuid() or case.status != 'PASS' or case.retained
                or identity.host_id != expected['host'] or json_bytes(case.recipe) != json_bytes(expected)
                or case.planned['key'] != expected['key']
                or not isinstance(owner, dict) or owner.get('uid') != identity.uid or owner.get('host_id') != identity.host_id
                or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
            raise ValueError('FreeBSD fixture requires its original assigned login-user case')
        case.guard()
        self.case, self.inputs, self.identity = case, inputs, identity
        self.environment, self.owner = dict(environment), load_json(json_bytes(owner))
        self.filesystem = expected['parameters'].get('filesystem_option') or 'ufs2'
        self.configured_close = expected['id'] == 'R04'
        self.keyfile_lifecycle = expected['id'] == 'R08'
        self.transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        self.python = administrator_python()
        self.base, self.scope = FREEBSD_STORAGE_FIXTURE_BASE, 'installed-freebsd-storage-fixture'
        self.sequence, self.claim, self.state, self.uncertain = 0, None, None, False

    def source_program(self):
        return administrator_freebsd_fixture_source(configured_close=self.configured_close, filesystem=self.filesystem)

    def request_extra(self, action):
        policy = {'profile_credential': 'keyfile'} if self.keyfile_lifecycle else {}
        if not action.startswith('observe-open-'): return policy
        if self.claim is None or self.state is None or self.state['status'] != 'closed':
            raise ValueError('FreeBSD mounted observation requires its original closed source')
        try:
            descriptor = open_mount_directory(self.claim['mountpoint'])
            try: mounted = self.probe.identity(self.claim['mountpoint'], descriptor)
            finally: os.close(descriptor)
            self.observed_mount = load_json(json_bytes(mounted))
            return policy | {'expected_mount': self.observed_mount}
        except BaseException:
            self.uncertain = True
            raise

    def validate_response(self, action, value):
        state = value['state']
        if value['claim'].get('filesystem', 'ufs2') != self.filesystem:
            raise ValueError('FreeBSD fixture changed its native filesystem')
        if value['claim'].get('configured_close', False) is not self.configured_close:
            raise ValueError('FreeBSD fixture changed its configured close policy')
        if self.keyfile_lifecycle and value['claim'].get('profile_credential') != 'keyfile':
            raise ValueError('FreeBSD fixture changed its GELI keyfile policy')
        required = {'schema', 'status', 'next_phase', 'sequence', 'pending_action', 'original_chain', 'current_chain'}
        if (not required <= set(state) <= required | {'release'} or type(state['schema']) is not int or state['schema'] != 1
                or type(state.get('sequence')) is not int or not 1 <= state['sequence'] < 1000000
                or state.get('pending_action') is not None):
            raise ValueError('FreeBSD fixture has an unknown or pending original observation')
        if action != 'inspect' and state['sequence'] != (1 if self.state is None else self.state['sequence'] + 1):
            raise ValueError('FreeBSD fixture response changed its original action sequence')
        if action.startswith('observe-open-'):
            chain = state.get('current_chain')
            if not isinstance(chain, dict) or json_bytes(chain.get('mount')) != json_bytes(self.observed_mount):
                raise ValueError('FreeBSD native fixture differs from its caller descriptor mount')
