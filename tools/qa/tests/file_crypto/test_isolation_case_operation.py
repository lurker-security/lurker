from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import shlex
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_case_operation import file_case_operation, inspect_file_case
from lurker_lab.suites.file_crypto.isolation_program import administrator_source


class FileCaseOperationControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        self.case = self.journal/'runs/file-case'
        self.claim = {'transaction': 'a'*32, 'lock': {'token': 'b'*32}, 'specification': {'schema': 3}}
        self.digest = hashlib.sha256(json.dumps(self.claim['specification'],sort_keys=True).encode()).hexdigest()
        self.supervisor = {'pid': 123, 'signature': 'original birth'}
        self.owner = self.claim | {'kind': 'file-case', 'supervisor': self.supervisor,'specification_sha256':self.digest}
        self.records = {('file-case','intent.json'):self.owner, (self.journal.name,'prepared.json'):{'specification_sha256':self.digest}}

    def metadata(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_case_operation.'
        stack.enter_context(patch(module+'root_path', side_effect=lambda path,*args:path))
        stack.enter_context(patch(module+'root_record', side_effect=lambda path:copy.deepcopy(self.records[(path.parent.name,path.name)])))

    def test_invalid_requests_and_arbitrary_execution_inputs_refuse_before_authority(self):
        for request in ({}, {'schema':1,'action':'prepare','transaction':'a'*32,'lock':{}},
            {'schema':1,'action':'file-case','transaction':'../root','lock':{}},
            {'schema':1,'action':'file-case','transaction':'a'*32,'lock':{},'argv':['/bin/sh']},
            {'schema':1,'action':'file-case','transaction':'a'*32,'lock':{},'credential':'private'}):
            with patch('lurker_lab.suites.file_crypto.isolation_case_operation.guard_owner') as guard,self.assertRaises(ValueError):
                file_case_operation(request)
            guard.assert_not_called()

    def test_read_only_observation_does_not_mutate_or_claim_a_pending_child_is_terminal(self):
        self.case.mkdir(parents=True)
        run = self.case/'age-encrypt'
        run.mkdir()
        (run/'observation.json').touch()
        packet = {'schema':1,'pid':234,'exit':None,'retained':True,'output_policy':'withhold'}
        self.records[('age-encrypt','observation.json')] = packet
        self.metadata()
        with patch('fcntl.flock',side_effect=AssertionError('must not acquire the live supervisor lock')):
            result = inspect_file_case(self.journal,self.claim)
        self.assertEqual(result['state'],'file-case-uncertain')
        self.assertEqual(result['supervisor'],self.supervisor)
        self.assertEqual(result['commands'],{'age-encrypt':{'observation':packet}})
        self.assertFalse((self.case/'result.json').exists())

    def test_changed_case_or_preparation_digest_cannot_supply_a_receipt(self):
        self.case.mkdir(parents=True)
        self.metadata()
        self.owner['specification_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError,'case or preparation owner'):
            inspect_file_case(self.journal,self.claim)

    def test_two_fixed_source_profiles_compile_below_the_native_argument_bound(self):
        for system in ('Linux','FreeBSD','DragonFly','NetBSD','OpenBSD'):
            for profile in ('lifecycle','file-case'):
                code = administrator_source(system,profile)
                compile(code,'<fixed-isolation-profile>','exec')
                self.assertLess(len(code.encode()),128*1024)
                if profile == 'lifecycle' and system == 'DragonFly':
                    self.assertLess(len(shlex.quote(code).encode()) + 512, 128*1024)
                adapter = {'Linux': 'linux', 'FreeBSD': 'bsd', 'DragonFly': 'bsd'}.get(system, 'other_bsd')
                self.assertIn('def ' + adapter + '_file_references(', code)
                self.assertNotIn('from lurker_lab',code)
                self.assertNotIn('import lurker_lab',code)
                self.assertIn('def file_case_operation(' if profile=='file-case' else 'def prepare_root(',code)
                self.assertNotIn('def prepare_root(' if profile=='file-case' else 'def file_case_operation(',code)
        with self.assertRaisesRegex(ValueError,'source profile'):
            administrator_source('Linux','arbitrary')
