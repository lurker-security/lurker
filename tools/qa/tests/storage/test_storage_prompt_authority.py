"""Authority dispatch and original-handle controls; no root SDK program executes."""

from datetime import timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.checks import native_probe
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.storage.storage_prompt_authority import LinuxPromptAuthority
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context


class StoragePromptAuthorityControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        owner={'uid':os.getuid(),'host_id':'debian','boot':'original-boot'}
        source={'device':2049,'inode':123,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}
        self.context=linux_prompt_context('debian','open-write','/owned/image','/protected/mount',owner,source)
        self.enterContext(patch('platform.system',return_value='Linux'))
        original_resolve=Path.resolve
        self.enterContext(patch('pathlib.Path.resolve',autospec=True,
                               side_effect=lambda path,*args,**kwargs:Path('/usr/bin/sudo') if str(path)=='/usr/bin/sudo'
                               else original_resolve(path,*args,**kwargs)))
        self.python=self.enterContext(patch('lurker_lab.suites.storage.storage_prompt_authority.administrator_python',return_value='/usr/bin/python3.13'))
        self.enterContext(patch('lurker_lab.suites.storage.storage_prompt_authority.root_path',side_effect=lambda p:Path(p)))
        self.query=self.enterContext(patch('lurker_lab.common.checks.native_probe.native_query',side_effect=self.observation))
        self.authority=LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))

    def observation(self,root,label,argv,**options):
        directory=root/label;directory.mkdir(mode=0o700)
        output=directory/'stdout';output.write_text('{"schema":1,"fact":"numeric-metadata-only"}')
        return {'exit':0,'stdout':{'path':str(output),'bytes':output.stat().st_size},'stderr':{'bytes':0}}

    def test_dispatch_is_fixed_os_python_isolated_stdlib_and_request_has_no_command_or_credential(self):
        value=self.authority('/dev/loop8');self.assertEqual(value,{'schema':1,'fact':'numeric-metadata-only'})
        argv=self.query.call_args.args[2]
        self.assertEqual(argv[:4],['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-loop-proof'])
        self.assertEqual(Path(argv[5]).name,'sudo');self.assertEqual(argv[6:12],['-n','/usr/bin/python3.13','-I','-S','-B','-c'])
        self.assertNotIn('import lurker_lab',argv[12]);self.assertNotIn('from lurker_lab',argv[12])
        request=json.loads(Path(argv[4]).read_bytes())
        self.assertEqual(set(request),{'schema','lock','image','expected_image','loop'})
        self.assertEqual(request['expected_image'],self.context['source']);self.assertEqual(request['loop'],'/dev/loop8')
        self.authority('/dev/loop8');self.assertEqual(self.python.call_count,2)
        self.assertEqual(self.authority.active(),[])

    def test_wrong_device_or_expired_deadline_starts_no_observer(self):
        with self.assertRaises(ValueError):self.authority('/dev/loop8p1')
        self.authority.deadline=utc_now()-timedelta(seconds=1)
        with self.assertRaises(ValueError):self.authority('/dev/loop8')
        self.query.assert_not_called();self.assertEqual(list(self.root.iterdir()),[])

    def test_root_refusal_stderr_or_oversized_output_never_becomes_a_kernel_observation(self):
        for result in ({'exit':1,'stderr':{'bytes':0},'stdout':{'bytes':0}},
                       {'exit':0,'stderr':{'bytes':1},'stdout':{'bytes':0}},
                       {'exit':0,'stderr':{'bytes':0},'stdout':{'bytes':16385}}):
            self.query.side_effect=None;self.query.return_value=result
            with self.assertRaises(ValueError):self.authority('/dev/loop8')

    def test_timeout_keeps_the_original_probe_handle_until_its_natural_terminal_exit(self):
        original=subprocess.Popen([sys.executable,'-c','import time;time.sleep(0.6)'],stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(original.wait)
        def expired(*args,**kwargs):
            kwargs['on_start'](original,{'pid':original.pid,'signature':process_identity(original.pid,'UTC'),'signature_tz':'UTC'})
            native_probe._probe_children.append(original)
            raise native_probe.NativeProbeTimeout({'pid':original.pid})
        self.query.side_effect=expired
        try:
            with self.assertRaises(native_probe.NativeProbeTimeout):self.authority('/dev/loop8')
            with patch.dict(os.environ,{'TZ':'Pacific/Honolulu'}):
                records=self.authority.active()
                self.assertEqual([entry['pid'] for entry in records],[original.pid])
                self.assertEqual(records[0]['signature'],process_identity(original.pid,'UTC'))
                self.assertEqual(records[0]['signature_tz'],'UTC')
            self.assertIs(self.authority.processes[0],original)
            self.authority.wait();self.assertEqual(original.returncode,0);self.assertEqual(self.authority.active(),[])
        finally:native_probe._probe_children.remove(original)

    def test_concurrent_unrelated_global_probe_cannot_be_claimed_as_this_authoritys_original_child(self):
        code='import pathlib,sys,time\nwhile not pathlib.Path(sys.argv[1]).exists():time.sleep(0.005)'
        first=self.root/'release-original';second=self.root/'release-unrelated'
        original=subprocess.Popen([sys.executable,'-c',code,str(first)],stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        unrelated=subprocess.Popen([sys.executable,'-c',code,str(second)],stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def expired(*args,**kwargs):
            kwargs['on_start'](original,{'pid':original.pid,'signature':process_identity(original.pid,'UTC'),'signature_tz':'UTC'})
            native_probe._probe_children.extend([original,unrelated]);raise native_probe.NativeProbeTimeout({'pid':original.pid})
        self.query.side_effect=expired
        try:
            with self.assertRaises(native_probe.NativeProbeTimeout):self.authority('/dev/loop8')
            self.assertEqual(self.authority.processes,[original]);self.assertIsNone(unrelated.poll())
            first.touch();self.authority.wait();self.assertEqual(original.returncode,0);self.assertIsNone(unrelated.poll())
        finally:
            first.touch();second.touch()
            for process in (original,unrelated):
                process.wait()
                if process in native_probe._probe_children:native_probe._probe_children.remove(process)

    def test_create_context_wrong_caller_or_shared_journal_refuses_before_dispatch(self):
        create=linux_prompt_context('debian','create','/owned/image','/protected/mount',self.context['lock'])
        with self.assertRaises(ValueError):LinuxPromptAuthority(create,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        with patch('os.geteuid',return_value=0):
            with self.assertRaises(ValueError):LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.query.assert_not_called()

    def installed_authority(self):
        self.context['lease_tools']={'cli_sha256':'a'*64,'helper_sha256':'b'*64}
        authority=LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.client={'pid':3001,'ppid':os.getpid(),'uids':[os.getuid()]*4,'state':'S','start_ticks':73}
        self.helper={'pid':4001,'uids':[0]*4,'state':'S','start_ticks':74,'boot':'original-boot'}
        self.enterContext(patch('lurker_lab.suites.storage.storage_prompt_authority.linux_process_identity',return_value=self.client))
        self.watch=self.enterContext(patch('lurker_lab.suites.storage.storage_prompt_authority.LinuxLeaseWatch')).return_value
        self.watch.request.return_value={'process':{'pid':os.getpid()},'fd':9};self.watch.active.return_value=[]
        self.watch.original=self.helper;self.watch.watcher={'pid':os.getpid(),'boot':'original-boot'};self.watch.bound=True
        self.change={};self.absence_state='absent';self.absence_change={}
        def observation(root,label,argv,**options):
            request=json.loads(Path(argv[4]).read_bytes());directory=root/label;directory.mkdir(mode=0o700)
            if label.startswith('lease-absence-'):
                value={'schema':1,'system':'Linux','boot':'original-boot',
                       'helper':{'schema':1,'pid':4001,'boot':'original-boot','original_start_ticks':74,
                                 'state':self.absence_state,'original_absent':self.absence_state!='present'}|self.absence_change}
                output=directory/'stdout';output.write_text(json.dumps(value))
                return {'exit':0,'stdout':{'path':str(output),'bytes':output.stat().st_size},'stderr':{'bytes':0}}
            loop={'schema':1,'system':'Linux','boot':'original-boot','image':self.context['image'],
                  'source':self.context['source'],'loop':'/dev/loop8'}
            lease={'schema':1,'system':'Linux','boot':'original-boot','source':self.context['source'],'loop':loop,
                   'client':self.client,'helper':self.helper,'source_fds':[4],'loop_fds':[5],'control':{'cookie':'original'},
                   'client_executable':{'path':'/usr/lib/lurker/bin/lurker','sha256':'a'*64},
                   'helper_executable':{'path':'/usr/lib/lurker/bin/lurker-helper','sha256':'b'*64},
                   'endpoint':{'path':'/private/control.sock'},'watcher':request['watcher']}
            output=directory/'stdout';output.write_text(json.dumps(loop|{'lease':lease|self.change}))
            return {'exit':0,'stdout':{'path':str(output),'bytes':output.stat().st_size},'stderr':{'bytes':0}}
        self.query.side_effect=observation
        return authority

    def test_installed_lease_is_discovered_once_then_original_handle_and_peer_are_rechecked_before_secret(self):
        authority=self.installed_authority()
        with self.assertRaises(ValueError):authority('/dev/loop8')
        value=authority.prove('/dev/loop8',3001);self.assertEqual(value['lease']['helper'],self.helper)
        self.assertEqual(self.query.call_count,2);self.watch.bind.assert_called_once_with(self.watch.request.return_value)
        authority.prove('/dev/loop8',3001);self.assertEqual(self.query.call_count,3)
        request=json.loads((self.root/'loop-proof-3-request.json').read_bytes())
        self.assertEqual(request['client'],self.client);self.assertEqual(request['cli_sha256'],'a'*64)
        self.assertEqual(request['watcher'],self.watch.request.return_value)
        argv=self.query.call_args.args[2];self.assertIn('observe_cli_loop_lease',argv[-1]);self.assertNotIn('import lurker_lab',argv[-1])
        self.watch.active.return_value=[{'pid':4001,'authority':'kernel-pidfd'}]
        self.assertEqual(authority.active(),self.watch.active.return_value)
        authority.wait();self.watch.wait.assert_called_once()

    def test_backing_file_discovery_has_no_loop_selector_and_binds_the_same_helper_before_returning(self):
        authority=self.installed_authority();value=authority.prove_source(3001)
        self.assertEqual(value['loop'],'/dev/loop8');self.assertEqual(self.query.call_count,2)
        first=json.loads((self.root/'loop-proof-1-request.json').read_bytes())
        second=json.loads((self.root/'loop-proof-2-request.json').read_bytes())
        self.assertNotIn('loop',first);self.assertEqual(first['expected_image'],self.context['source'])
        self.assertIsNone(first['watcher']);self.assertEqual(second['loop'],'/dev/loop8')
        self.assertEqual(second['watcher'],self.watch.request.return_value)
        self.assertIn('def observe_cli_source_lease(',self.query.call_args_list[0].args[2][12])
        self.assertNotIn('def observe_cli_source_lease(',self.query.call_args_list[1].args[2][12])
        authority.prove_source(3001)
        third=json.loads((self.root/'loop-proof-3-request.json').read_bytes())
        self.assertEqual(third['loop'],'/dev/loop8');self.assertEqual(self.watch.bind.call_count,2)

    def test_absence_is_observed_once_after_the_original_witnessed_helper_is_kernel_terminal(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001)
        result=authority.finish();self.assertTrue(authority.retirement_complete());self.assertEqual(authority.retirement_pending(),[])
        self.assertTrue(result['helper']['original_absent'])
        request=json.loads((self.root/'lease-absence-3-request.json').read_bytes())
        self.assertEqual(request,{'schema':1,'lock':self.context['lock'],'guardian':self.watch.watcher,'helper':self.helper})
        argv=self.query.call_args.args[2];self.assertIn('observe_lease_helper_absence',argv[-1]);self.assertNotIn('import lurker_lab',argv[-1])
        calls=self.query.call_count
        with self.assertRaises(ValueError):authority.finish()
        self.assertEqual(self.query.call_count,calls)

    def test_each_observation_has_the_same_limit(self):
        now = utc_now()
        authority = self.installed_authority()
        with patch('lurker_lab.suites.storage.storage_prompt_authority.utc_now', return_value=now):
            authority.deadline = now + timedelta(seconds=90)
            authority.prove('/dev/loop8', 3001)
            self.assertEqual([c.kwargs['timeout'] for c in self.query.call_args_list], [60, 60])
            authority.finish()
            self.assertEqual(self.query.call_args.kwargs['timeout'], 60)

    def test_proof_and_absence_cannot_extend_the_case_deadline(self):
        authority = self.installed_authority()
        now = utc_now()
        authority.deadline = now + timedelta(seconds=12)
        with patch('lurker_lab.suites.storage.storage_prompt_authority.utc_now', return_value=now):
            authority.prove('/dev/loop8', 3001)
            authority.finish()
        self.assertEqual([c.kwargs['timeout'] for c in self.query.call_args_list], [12, 12, 12])

    def test_present_zombie_does_not_satisfy_retirement(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001);self.absence_state='present'
        with self.assertRaises(ValueError):authority.finish()
        self.assertFalse(authority.retirement_complete());self.assertEqual(authority.retirement['helper']['state'],'present')
        self.assertEqual(authority.retirement_pending()[0]['original_start_ticks'],74)

    def test_different_birth_does_not_satisfy_original_retirement(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001);self.absence_change={'original_start_ticks':75}
        with self.assertRaises(ValueError):authority.finish()
        self.assertIsNone(authority.retirement);self.assertFalse(authority.retirement_complete())

    def test_live_helper_cannot_become_absence_by_waiting(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001)
        self.watch.active.return_value=[{'pid':4001,'authority':'kernel-pidfd'}];calls=self.query.call_count
        with self.assertRaises(ValueError):authority.finish()
        self.assertEqual(self.query.call_count,calls);self.assertFalse(authority.retirement_complete())

    def test_expired_deadline_does_not_dispatch_or_clear_pending_original_absence(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001);calls=self.query.call_count
        authority.deadline=utc_now()-timedelta(seconds=1)
        with self.assertRaises(ValueError):authority.finish()
        self.assertEqual(self.query.call_count,calls);self.assertFalse(authority.retirement_complete())
        self.assertEqual(authority.retirement_pending()[0]['pid'],4001)

    def test_absence_observation_timeout_keeps_its_original_probe_and_pending_birth(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001)
        original=subprocess.Popen([sys.executable,'-c','import time;time.sleep(0.6)'],stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(original.wait)
        def expired(*args,**kwargs):
            kwargs['on_start'](original,{'pid':original.pid,'signature':process_identity(original.pid,'UTC'),'signature_tz':'UTC'})
            native_probe._probe_children.append(original)
            raise native_probe.NativeProbeTimeout({'pid':original.pid})
        self.query.side_effect=expired
        try:
            with self.assertRaises(native_probe.NativeProbeTimeout):authority.finish()
            self.assertFalse(authority.retirement_complete());self.assertEqual(authority.retirement_pending()[0]['pid'],4001)
            self.assertEqual([entry['pid'] for entry in authority.active()],[original.pid]);authority.wait()
        finally:native_probe._probe_children.remove(original)
        self.watch.wait.assert_called_once()

    def test_replaced_helper_peer_or_executable_cannot_rebind_an_admitted_original_lease(self):
        authority=self.installed_authority();authority.prove('/dev/loop8',3001)
        for change in ({'helper':self.helper|{'start_ticks':75}},{'control':{'cookie':'other'}},
                       {'client_executable':{'path':'/usr/lib/lurker/bin/lurker','sha256':'c'*64}},
                       {'helper_executable':None}):
            self.change=change
            with self.assertRaises(ValueError):authority.prove('/dev/loop8',3001)
        self.assertEqual(self.watch.bind.call_count,1)

    def test_original_guardian_child_identity_is_required_before_root_dispatch(self):
        authority=self.installed_authority();self.client['ppid']+=1
        with self.assertRaises(ValueError):authority.prove('/dev/loop8',3001)
        self.query.assert_not_called()

    def test_unavailable_pidfd_witness_retains_the_first_original_helper_handle(self):
        authority=self.installed_authority();observe=self.query.side_effect
        def observation(*args,**kwargs):
            if self.query.call_count==2:raise native_probe.NativeProbeTimeout({'pid':5001})
            return observe(*args,**kwargs)
        self.query.side_effect=observation
        self.watch.active.return_value=[{'pid':4001,'authority':'kernel-pidfd','witness_bound':False}]
        with self.assertRaises(native_probe.NativeProbeTimeout):authority.prove('/dev/loop8',3001)
        self.assertIs(authority.watch,self.watch);self.watch.bind.assert_not_called()
        self.assertEqual(authority.active(),self.watch.active.return_value)
