"""FreeBSD mounted worker receipt and ordered case assertion controls."""

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


class FreeBSDStoragePayloadCaseControls(unittest.TestCase):
    def setUp(self):
        # Share the deterministic receipt producer used by the Linux protocol
        # controls. Neither set of controls supplies product qualification.
        from storage.test_storage_payload_case import StoragePayloadCaseControls
        StoragePayloadCaseControls.setUp(self)
        recipe = storage_smoke_recipe('freebsd', 'S03')
        planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   'assertions': [step['id'] for step in recipe['assertions']]}
        self.case = Case(self.case.plan, planned, recipe, '1'*64, self.root / 'freebsd-results', self.root / 'freebsd-work')
        self.fixture = Mock(spec=FreeBSDStorageFixture)
        self.fixture.case, self.fixture.uncertain, self.fixture.transaction = self.case, False, 'a'*32
        self.fixture.identity = SimpleNamespace(uid=os.getuid(), sudo='/usr/local/bin/sudo')
        self.fixture.owner, self.fixture.environment = {'uid': os.getuid()}, {}
        root = '/srv/build/lurker/protected/lab/freebsd-storage-fixtures/' + 'a'*32
        self.fixture.claim = {'image': root + '/source/image', 'source': {'inode': 73}, 'mountpoint': root + '/mnt'}
        self.chain = {'system': 'FreeBSD', 'mount': {'mountpoint': root + '/mnt', 'root': {'uid': os.getuid()}},
                      'source': {'inode': 73}, 'md': {'unit': 'md7'}, 'ufs2': {'filesystem_id': 'original'}}
        self.fixture.state = {'status': 'open', 'current_chain': self.chain}
        self.inputs.tools['cc'] = '/usr/bin/cc'
        self.case.operation = Mock(side_effect=self.execute)

    def ready(self, phase='write'):
        from storage.test_storage_payload_case import StoragePayloadCaseControls
        return StoragePayloadCaseControls.ready(self, phase)

    def execute(self, *args, **kwargs):
        from storage.test_storage_payload_case import StoragePayloadCaseControls
        operation = StoragePayloadCaseControls.execute(self, *args, **kwargs)
        path = Path(operation['log'])
        value = json.loads(path.read_bytes())
        value['profile'] = 'installed-freebsd-storage-v1'
        path.write_bytes(json_bytes(value))
        return operation

    def run_phase(self):
        from lurker_lab.suites.storage.storage_payload_case import storage_payload_case
        return storage_payload_case(self.case, self.inputs, self.fixture, self.root / 'pinned-inputs', self.phase)

    def test_all_four_phases_bind_the_freebsd_source_and_compiler_in_the_worker_manifest(self):
        for phase in ('write', 'namespace', 'append', 'verify'):
            self.ready(phase)
            self.run_phase()
            argv = self.case.operation.call_args.args[1]
            manifest = json.loads(Path(argv[-1]).read_bytes())
            self.assertEqual((manifest['profile'], manifest['compiler'], manifest['chain_request']['md']),
                             ('installed-freebsd-storage-v1', '/usr/bin/cc', 'md7'))
            self.assertNotIn('loop', manifest['chain_request'])
            self.assertEqual(self.case.steps[-1]['status'], 'PASS')

    def test_changed_ufs2_identity_fails_the_final_source_assertion(self):
        self.ready()
        self.mutate = lambda value: value['source_after']['ufs2'].update(filesystem_id='foreign')
        with self.assertRaises(CaseFailed): self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'], 'payload-write-source-chain-stable')

    def test_two_malformed_mixed_chains_cannot_compare_equal_as_success(self):
        self.ready()
        self.chain['btrfs'] = {}
        with self.assertRaises(CaseFailed): self.run_phase()
        self.assertEqual(self.case.steps[-1]['id'], 'payload-write-source-chain-stable')
