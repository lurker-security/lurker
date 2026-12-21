"""Real private pipes and original guardians, using inert JSON protocol programs."""

from datetime import timedelta
import json
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.private_json import execute_private_json, retained_json_guardians
from lurker_lab.suites.interfaces.private_json_facts import admit_private_json_result, private_observation_record


READ='import json,sys,os;request=json.load(sys.stdin);'
SUCCESS='print(json.dumps({"ok":True,"logs":[{"level":"success","message":request.get("message","")}],"error":None}))'


class PrivateJsonControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.temporary.cleanup)
        cls.base=Path(cls.temporary.name).resolve();cls.archive=cls.base/'tools.zip'
        cls.packaged=package_tools(cls.archive)

    def setUp(self):
        self.root=self.base/self.id().split('.')[-1]
        self.secret=secrets.token_urlsafe(24)
        self.opaque='Opaque-'+secrets.token_urlsafe(16)
        self.request={'action':'create','passphrase':self.secret,'target':'/inert/public-target','message':self.opaque}

    def execute(self,code,timeout=5,request=None,extra=()):
        return execute_private_json([sys.executable,'-c',code,*map(str,extra)],self.base,
                    {'HOME':str(self.base),'PATH':'/usr/bin:/bin'},self.root,timeout,
                    utc_text(utc_now()+timedelta(seconds=15)),request=self.request if request is None else request,
                    python=sys.executable,tools_archive=self.archive,tools_sha256=self.packaged['sha256'])

    def assert_private(self):
        for path in self.root.rglob('*'):
            if path.is_file():
                data=path.read_bytes();self.assertNotIn(self.secret.encode(),data,str(path))
                self.assertNotIn(json.dumps(self.secret)[1:-1].encode(),data,str(path))
                self.assertNotIn(self.opaque.encode(),data,str(path))
                self.assertNotIn(b'x'*1024,data,str(path))

    def finish(self,result):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if (self.root/'child-terminal.json').is_file() and result['guardian']['pid'] not in retained_json_guardians():
                return read_json(self.root/'child-terminal.json')
            time.sleep(0.02)
        self.fail('original private JSON guardian did not finish naturally')

    def test_helper_receives_nonterminal_json_stdin_and_only_facts_are_published(self):
        code=READ+'assert not os.isatty(0);assert len(request["passphrase"])>=16;'+SUCCESS
        result=self.execute(code)
        self.assertEqual((result['status'],result['exit'],result['protocol_valid'],result['retained']),('completed',0,True,False))
        self.assertEqual(result['response']['ok'],True);self.assertTrue(result['input_complete'] and result['output_eof'])
        self.assertTrue(result['process']['signature']);self.assertTrue(result['guardian']['signature'])
        self.assertEqual(self.finish(result)['exit'],0);self.assert_private()

    def test_helper_can_record_only_fixed_error_terms(self):
        result = self.execute(READ + 'print(json.dumps({"ok":False,"logs":[],"error":"cgdconfig Permission denied " + request["message"]}))')
        self.assertTrue(result['protocol_valid'])
        self.assertEqual(result['response']['error_terms'], ['Permission denied', 'cgdconfig'])
        self.finish(result)
        self.assert_private()

    def test_helper_operation_error_is_preserved_without_its_private_error_text(self):
        result=self.execute(READ+'print(json.dumps({"ok":False,"logs":[],"error":request["message"]}))')
        self.assertTrue(result['protocol_valid']);self.assertFalse(result['response']['ok'])
        self.assertFalse(result['response']['error_absent']);self.finish(result);self.assert_private()

    def test_echoed_credential_is_withheld_and_never_counts_as_valid_protocol(self):
        result=self.execute(READ+'print(json.dumps({"ok":False,"logs":[],"error":request["passphrase"]}))')
        self.assertFalse(result['protocol_valid']);self.assertEqual(result['protocol_error'],'credential-exposed')
        self.finish(result);self.assert_private()

    def test_malformed_json_and_diagnostic_bytes_never_reach_evidence(self):
        result=self.execute(READ+'sys.stderr.write(request["passphrase"]);print("not-json")')
        self.assertFalse(result['protocol_valid']);self.assertFalse(result['response']['stderr_empty'])
        self.finish(result);self.assert_private()

    def test_timeout_retains_the_same_process_and_late_success_cannot_replace_failure(self):
        marker=self.base/('marker-'+secrets.token_hex(8))
        code=READ+'import pathlib,signal,time;signal.signal(signal.SIGHUP,lambda *_:os._exit(99));time.sleep(1.5);pathlib.Path(sys.argv[1]).write_text("finished");'+SUCCESS
        result=self.execute(code,timeout=1,extra=[marker])
        self.assertEqual((result['status'],result['retained']),('timeout',True))
        frozen=(self.root/'result.json').read_bytes()
        self.assertEqual(self.finish(result)['exit'],0);self.assertEqual(marker.read_text(),'finished')
        self.assertEqual((self.root/'result.json').read_bytes(),frozen);self.assert_private()

    def test_large_output_is_bounded_and_original_child_is_not_terminated(self):
        result=self.execute(READ+'sys.stdout.write("x"*70000);sys.stdout.flush();'+SUCCESS)
        self.assertEqual(result['protocol_error'],'output-limit')
        self.finish(result);self.assert_private()

    def test_close_uses_a_private_json_pipe_without_a_credential(self):
        result=self.execute(READ+'assert request["action"]=="unmount";'+SUCCESS,
                            request={'action':'unmount','target':'/inert/public-target'})
        self.assertTrue(result['protocol_valid']);self.finish(result);self.assert_private()

    def test_invalid_or_public_credentials_refuse_before_creating_any_operation(self):
        bad={'action':'create','passphrase':'too-short'}
        with self.assertRaises(ValueError):self.execute(READ+SUCCESS,request=bad)
        self.assertFalse(self.root.exists())
        with self.assertRaises(ValueError):self.execute(READ+SUCCESS+'#'+self.secret)
        self.assertFalse(self.root.exists())

    def test_journal_replay_does_not_launch_a_second_helper(self):
        result=self.execute(READ+SUCCESS);self.finish(result)
        original=(self.root/'result.json').read_bytes()
        with self.assertRaises(FileExistsError):self.execute(READ+SUCCESS)
        self.assertEqual((self.root/'result.json').read_bytes(),original);self.assert_private()

    def test_json_escaped_echo_is_detected_without_publishing_the_escaped_credential(self):
        self.secret+='"-suffix';self.request['passphrase']=self.secret
        result=self.execute(READ+'print(json.dumps({"ok":False,"logs":[],"error":request["passphrase"]}))')
        self.assertEqual(result['protocol_error'],'credential-exposed')
        self.finish(result);self.assert_private()

    def test_late_input_reader_finishes_original_large_request_without_a_restart(self):
        self.request['padding']='x'*15000
        code='import time;time.sleep(1.5);'+READ+SUCCESS
        result=self.execute(code,timeout=1)
        self.assertEqual((result['status'],result['retained']),('timeout',True))
        self.assertEqual(self.finish(result)['exit'],0);self.assert_private()

    def test_descendant_pipe_owner_is_retained_after_the_original_helper_exits(self):
        marker=self.base/('descendant-'+secrets.token_hex(8))
        code=READ+SUCCESS+';sys.stdout.flush();import pathlib,time;pid=os.fork();\nif pid:os._exit(0)\ntime.sleep(1.5);os.write(1,request["passphrase"].encode());pathlib.Path(sys.argv[1]).write_text("finished");os._exit(0)'
        result=self.execute(code,timeout=1,extra=[marker])
        self.assertEqual((result['status'],result['exit'],result['retained'],result['output_eof']),('timeout',0,True,False))
        original=(self.root/'result.json').read_bytes()
        self.assertEqual(self.finish(result)['exit'],0);self.assertEqual(marker.read_text(),'finished')
        self.assertEqual((self.root/'result.json').read_bytes(),original);self.assert_private()

    def test_extra_or_mistyped_facts_cannot_publish_native_output_as_metadata(self):
        result=self.execute(READ+SUCCESS);self.finish(result)
        value=read_json(self.root/'result.json');child=read_json(self.root/'child.json')
        args=(self.root,result['guardian'],result['deadline'],child)
        self.assertTrue(admit_private_json_result(value,*args))
        for fields in ({'unexpected':self.secret},{'schema':True},{'exit':True},{'protocol_error':self.secret},
                       {'response':value['response']|{'error':self.secret}},
                       {'response':value['response']|{'ok':self.secret}}):
            self.assertFalse(admit_private_json_result(value|fields,*args))
        self.assert_private()

    def test_missing_malformed_linked_and_special_result_records_are_not_read_as_proofs(self):
        directory=self.base/('records-'+secrets.token_hex(8));directory.mkdir()
        path=directory/'record';self.assertIsNone(private_observation_record(path))
        path.write_bytes(b'not json');self.assertIsNone(private_observation_record(path))
        path.unlink();path.symlink_to('/does-not-exist');self.assertIsNone(private_observation_record(path))
        path.unlink();import os;os.mkfifo(path,0o600);self.assertIsNone(private_observation_record(path))
