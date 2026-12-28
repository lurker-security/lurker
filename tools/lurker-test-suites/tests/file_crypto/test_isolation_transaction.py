import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_devfs import PREVIOUS_ROOT_BASE
from lurker_lab.suites.file_crypto.isolation_transaction import FileIsolationTransaction, release_preparation, retained_preparation


class FileTransactionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.calls, self.evidence = [], []
        self.responses = {'prepare': {'state': 'prepared-unstarted'}, 'file-case': {'state': 'file-case-terminal'},
            'inspect-file-case': {'state': 'file-case-terminal'}, 'inspect': {'state': 'prepared-unstarted'},
            'retire-unstarted': {'state': 'retired-unstarted', 'root_absent': True},
            'retire-file-case': {'state': 'retired-file-case', 'root_absent': True},
            'retire-unprepared': {'state': 'retired-unprepared', 'root_absent': True},
            'retire-device-preparation': {'state': 'retired-unprepared', 'root_absent': True}}
        self.case = SimpleNamespace(plan_sha256='a'*64, recipe={'key':'debian/E11/control'}, retained=[], cleanup='unknown',
            operation=self.operation, cleanup_operation=self.operation, add_evidence=lambda name,value:self.evidence.append((name,value)))
        self.inputs = SimpleNamespace(source=self.root, environment={'PATH':'/usr/bin'})
        self.identity = SimpleNamespace(system='Linux', sudo='/usr/bin/sudo')
        self.state, self.lock = {}, {'token':'b'*32,'uid':1001}
        patched = patch('lurker_lab.suites.file_crypto.isolation_transaction.administrator_source', side_effect=lambda system,profile:'fixed-'+profile)
        patched.start()
        self.addCleanup(patched.stop)
        self.transaction = FileIsolationTransaction(self.case,self.inputs,self.identity,self.state,self.lock,'/usr/bin/python3')

    def test_recovery_binds_one_unstarted_grant_and_requires_proof_of_release(self):
        self.identity.system = 'DragonFly'
        key = self.case.recipe['key']
        target = SimpleNamespace(sha=self.case.plan_sha256, identity=self.identity, owner=self.lock,
                                 grants=[dict(key=key)], output=self.root)
        record = dict(key=key, cleanup='unknown', steps=[dict(id='isolation-prepared')])
        tx = self.transaction.transaction
        python = '/usr/local/bin/python3.14'
        retained = self.transaction.resource | dict(path=PREVIOUS_ROOT_BASE+'/'+tx)
        reports = {'isolation-prepare-command': dict(argv=[self.identity.sudo, '-n', python],
                   status='completed', exit=1, retained=False),
                   'cleanup-isolation-inspect-result': dict(state='preparation-uncertain', transaction=tx,
                   lock=self.lock, device_mounted=False), 'retained-resources': dict(resources=[retained])}
        def read():
            return retained_preparation(target, record, python, lambda name, label: reports[label])
        request = read()
        proof = dict(transaction=tx, lock=self.lock, state='retired-unprepared', root_absent=True,
                     execution_started=False, references=dict(processes=[42]))
        with patch('lurker_lab.suites.packages.retained_host.run', return_value=proof):
            with self.assertRaises(ValueError):
                release_preparation(target, python, request)
            self.assertFalse((self.root/'isolation-released.json').exists())
            proof['references']['processes'].clear()
            release_preparation(target, python, request)
            self.assertTrue((self.root/'isolation-released.json').exists())
        for change in ({'path': '/elsewhere'}, {'lock': {}}, {'transaction': '0'*32}):
            reports['retained-resources']['resources'] = [retained | change]
            with self.assertRaises(ValueError):
                read()

    def operation(self,label,argv,cwd,environment,**options):
        request = json.loads(options['control_input'])
        self.calls.append((request['action'],request,argv))
        record = self.responses[request['action']]
        response = {'schema':1,'transaction':request['transaction'],'lock':request['lock']} | record
        log = self.root/(str(len(self.calls))+'.json')
        log.write_text(json.dumps(response))
        return {'status':'completed','exit':0,'retained':False,'log':str(log)}

    def test_prepared_and_executed_root_uses_case_profile_and_its_changed_tree_retirement(self):
        self.transaction.prepare({'public':'control'})
        self.transaction.execute()
        cleanup = self.transaction.cleanup()
        self.assertTrue(cleanup['clean'])
        self.assertEqual([name for name,_,_ in self.calls],['prepare','file-case','inspect-file-case','retire-file-case'])
        self.assertEqual(self.calls[0][2][-1],'fixed-lifecycle')
        self.assertEqual(self.calls[1][2][-1],'fixed-file-case')
        self.assertEqual(self.calls[0][1]['specification'],{'public':'control'})
        self.assertEqual(set(self.calls[1][1]),{'schema','action','transaction','lock'})
        before = len(self.calls)
        self.assertEqual(self.transaction.cleanup(),cleanup)
        self.assertEqual(len(self.calls),before)

    def test_failed_preparation_uses_only_original_incomplete_reconciliation(self):
        for mounted,retire in ((False,'retire-unprepared'),(True,'retire-device-preparation')):
            with self.subTest(mounted=mounted):
                self.setUp()
                self.responses['prepare'] = {'state':'refused'}
                self.responses['inspect'] = {'state':'preparation-uncertain','device_mounted':mounted}
                self.transaction.prepare({'public':'control'})
                self.assertTrue(self.transaction.cleanup()['clean'])
                self.assertEqual([name for name,_,_ in self.calls],['prepare','inspect',retire])

    def test_interrupted_case_is_observed_and_retired_without_reexecuting(self):
        self.transaction.prepare({'public':'control'})
        self.responses['file-case'] = {'state':'refused'}
        self.responses['inspect-file-case'] = {'state':'file-case-uncertain'}
        self.transaction.execute()
        self.assertTrue(self.transaction.cleanup()['clean'])
        self.assertEqual([name for name,_,_ in self.calls].count('file-case'),1)
        self.assertEqual(self.calls[-1][0],'retire-file-case')

    def test_retained_process_prevents_any_cleanup_and_preserves_the_same_root_owner(self):
        self.transaction.prepare({'public':'control'})
        self.case.retained.append({'kind':'process','pid':123,'reason':'timeout'})
        before = len(self.calls)
        self.assertFalse(self.transaction.cleanup()['clean'])
        self.assertEqual(len(self.calls),before)
        root = self.case.retained[-1]
        self.assertEqual((root['kind'],root['transaction'],root['lock']),('file-isolation-root',self.transaction.transaction,self.lock))
        self.assertEqual(self.case.cleanup,'unknown')

    def test_wrong_transaction_or_failed_retirement_never_claims_cleanup(self):
        self.transaction.prepare({'public':'control'})
        self.responses['retire-unstarted']['transaction'] = '0'*32
        self.assertFalse(self.transaction.cleanup()['clean'])
        self.assertEqual(self.state['file_isolations'][self.transaction.transaction]['phase'],'retained')

    def test_worker_cannot_repeat_preparation_or_execution(self):
        self.transaction.prepare({'public':'control'})
        with self.assertRaisesRegex(ValueError,'cannot be repeated'):
            self.transaction.prepare({'public':'control'})
        self.transaction.execute()
        with self.assertRaisesRegex(ValueError,'original prepared'):
            self.transaction.execute()

    def test_cleanup_observation_error_preserves_ownership_without_exception_details(self):
        self.transaction.prepare({'public':'control'})
        self.case.cleanup_operation = lambda *args,**kwargs: (_ for _ in ()).throw(OSError('private observer details'))
        result = self.transaction.cleanup()
        self.assertFalse(result['clean'])
        self.assertEqual(result['error_type'],'OSError')
        self.assertNotIn('private observer details',json.dumps(self.evidence))
        self.assertEqual(self.case.retained[-1]['transaction'],self.transaction.transaction)
