"""Actual PTYs with inert CLI-shaped programs; no installed product qualification."""

from datetime import timedelta
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json,read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context, storage_prompt_sequence
from lurker_lab.suites.interfaces.terminal import execute_terminal,retained_guardians
from lurker_lab.suites.interfaces import terminal_worker


SECRET=b'Private-Storage-Terminal-Secret-86345'
HIDDEN='''import os,pathlib,select,sys,termios,time
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty.fileno());flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty.fileno(),termios.TCSANOW,flags)
image=pathlib.Path(sys.argv[2]);marker=image.parent/'marker.txt'
stage=image.parent/('.lurker-vault-%06d' % (os.getpid() % 1000000))/'container'
stage.parent.mkdir(mode=0o700)
fd=os.open(stage,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912)
pinned='/proc/'+str(os.getpid())+'/fd/'+str(fd)
'''


@unittest.skipUnless(platform.system()=='Linux' and os.geteuid()!=0,'the native Linux login-user PTY is required')
class StorageTerminalControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.temporary.cleanup)
        cls.base=Path(cls.temporary.name).resolve();cls.archive=cls.base/'tools.zip';cls.packaged=package_tools(cls.archive)

    def setUp(self):
        self.directory=self.base/uuid.uuid4().hex;self.directory.mkdir(mode=0o700)
        self.root=self.directory/'terminal';self.image=self.directory/'image';self.mountpoint=self.directory/'mount'
        self.owner={'uid':os.getuid(),'host_id':'debian','boot':'original-boot'}
        self.context=linux_prompt_context('debian','create',str(self.image),str(self.mountpoint),self.owner)
        self.binary=self.directory/'lurker-fixture'

    def execute(self,code,*,argv=None,**changes):
        self.binary.write_text('#!'+sys.executable+'\n'+code);self.binary.chmod(0o700)
        options={'prompts':['linux-format','linux-verify','linux-initialize'],'credentials':[SECRET]*3,
                 'withhold_output':True,'storage_context':self.context}|changes
        return execute_terminal(argv or [str(self.binary),'create',str(self.image),'--size=512MiB'],self.directory,
                                {'HOME':str(self.directory),'PATH':'/usr/bin:/bin'},self.root,5,
                                utc_text(utc_now()+timedelta(seconds=10)),python=sys.executable,
                                tools_archive=self.archive,tools_sha256=self.packaged['sha256'],**options)

    def finish(self,result):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if result['guardian']['pid'] not in retained_guardians():return
            time.sleep(0.01)
        self.fail('the original inert terminal process did not complete naturally')

    def assert_private(self):
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(SECRET,path.read_bytes(),str(path))
                self.assertNotIn(b'opaque storage output',path.read_bytes(),str(path))

    def test_original_create_stage_and_all_three_prompts_complete_through_the_real_guardian(self):
        code=HIDDEN+'''values=[]
for prompt in (b'Enter passphrase for '+os.fsencode(pinned)+b': ',b'Verify passphrase: ',b'Enter passphrase for '+os.fsencode(stage)+b': '):
 tty.write(prompt);values.append(tty.readline())
tty.write(b'\\nopaque storage output\\n')
if not (len(values[0])>16 and values[0]==values[1]==values[2]):raise SystemExit(9)
stage.rename(image)
'''
        result=self.execute(code)
        self.assertEqual((result['status'],result['exit'],result['prompts'],result['retained']),('completed',0,3,False))
        self.assertTrue(result['protocol_valid']);self.assertEqual(self.image.stat().st_size,536870912);self.assert_private()

    def execute_veracrypt(self, code):
        profile = {'backend': 'veracrypt', 'cipher': 'serpent'}
        context = linux_prompt_context(
            'debian', 'create', str(self.image), str(self.mountpoint), self.owner, create_profile=profile,
        )
        argv = [str(self.binary), 'create', '--method', 'veracrypt', '--mode', 'privileged', '--cipher', 'serpent', str(self.image), '--size=512MiB']
        header = HIDDEN.replace('sys.argv[2]', 'sys.argv[-2]')
        return self.execute(header + code, argv=argv, storage_context=context, prompts=storage_prompt_sequence(context))

    def test_veracrypt_create_confirms_password_before_the_original_stage_prompt(self):
        code = '''values=[]
for prompt in (b'Enter password: ', b'Re-enter password: ', b'Enter passphrase for '+os.fsencode(stage)+b': '):
 tty.write(prompt);values.append(tty.readline())
tty.write(b'\\nopaque storage output\\n')
if not (len(values[0])>16 and values[0]==values[1]==values[2]):raise SystemExit(9)
stage.rename(image)
'''
        result = self.execute_veracrypt(code)
        self.assertEqual((result['status'], result['exit'], result['prompts'], result['protocol_valid']),
                         ('completed', 0, 3, True))
        self.assertEqual(self.image.stat().st_size, 536870912)
        self.assert_private()

    def test_veracrypt_create_withholds_password_when_the_destination_appears(self):
        code = """tty.write(b'Enter password: ')
time.sleep(0.03);image.write_bytes(b'new protected entry');time.sleep(0.5)
marker.write_text('input' if select.select([tty],[],[],0)[0] else 'no-input')
"""
        result = self.execute_veracrypt(code)
        self.assertEqual((result['protocol_error'], result['prompts']), ('storage-prompt-source-mismatch', 0))
        self.finish(result)
        self.assertEqual((self.directory / 'marker.txt').read_text(), 'no-input')
        self.assertEqual(self.image.read_bytes(), b'new protected entry')
        self.assert_private()

    def test_replaced_stage_during_the_echo_interval_receives_no_private_input(self):
        code=HIDDEN+'''tty.write(b'Enter passphrase for '+os.fsencode(stage)+b': ')
time.sleep(0.03);stage.rename(image.parent/'original-stage')
fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912);os.close(fd)
time.sleep(0.5)
marker.write_text('input' if select.select([tty],[],[],0)[0] else 'no-input')
'''
        result=self.execute(code);self.assertEqual((result['protocol_error'],result['prompts']),('storage-prompt-source-mismatch',0))
        self.finish(result);self.assertEqual((self.directory/'marker.txt').read_text(),'no-input');self.assert_private()

    def test_foreign_stage_pid_and_authorization_prompts_receive_no_secret(self):
        for variant in ('foreign','authorization'):
            # Each declaration has a distinct original operation journal.
            if variant=='authorization':self.root=self.directory/'authorization-terminal'
            code=HIDDEN+('stage=pathlib.Path(\'/proc/\'+str(os.getpid()+1)+\'/fd/3\')\n' if variant=='foreign' else '')
            code+=("tty.write(b'[sudo] password for operator: ')\n" if variant=='authorization' else
                   "tty.write(b'Enter passphrase for '+os.fsencode(stage)+b': ')\n")
            code+='time.sleep(0.4);marker.write_text("input" if select.select([tty],[],[],0)[0] else "no-input")\n'
            result=self.execute(code)
            self.assertEqual(result['protocol_error'],'authorization-prompt' if variant=='authorization' else 'storage-prompt-source-mismatch')
            self.assertEqual(result['prompts'],0);self.finish(result)
            self.assertEqual((self.directory/'marker.txt').read_text(),'no-input');self.assert_private()

    def test_changed_command_output_policy_or_credential_sequence_refuses_before_dispatch(self):
        for changes in ({'withhold_output':False},{'prompts':['Passphrase: '],'credentials':[SECRET]},
                        {'credentials':[SECRET,SECRET,b'Different-Private-Storage-Secret']},
                        {'storage_context':self.context|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}},
                        {'storage_context':self.context|{'image':str(self.directory/'foreign')}}):
            with self.assertRaises(ValueError):self.execute('raise SystemExit(0)',**changes)
            self.assertFalse(self.root.exists())

    def test_public_context_cannot_contain_a_private_credential(self):
        for secret in (SECRET,b'Quoted-Storage-Secret-"-86420'):
            with self.assertRaisesRegex(ValueError,'public storage context'):
                self.execute('raise SystemExit(0)',credentials=[secret]*3,
                             storage_context=self.context|{'lock':self.owner|{'operation':secret.decode()}})
        self.assertFalse(self.root.exists())

    def test_guardian_retains_an_original_proof_process_after_the_primary_child_exits(self):
        self.root.mkdir(mode=0o700)
        source={'device':2049,'inode':123,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}
        context=linux_prompt_context('debian','open-write',str(self.image),str(self.mountpoint),self.owner,source)
        code=HIDDEN.split('image=')[0]+"tty.write(b'Enter passphrase for /dev/loop8: ');time.sleep(0.2)\n"
        self.binary.write_text('#!'+sys.executable+'\n'+code);self.binary.chmod(0o700)
        intent={'argv':[str(self.binary),'mount','--method','luks2',str(self.image),str(self.mountpoint)],'cwd':str(self.directory),
                'environment':{'HOME':str(self.directory),'PATH':'/usr/bin:/bin'},'prompts':['linux-open'],
                'deadline':utc_text(utc_now()+timedelta(seconds=5)),'output_policy':'withhold','storage_context':context}
        atomic_json(self.root/'intent.json',intent)
        process=subprocess.Popen([sys.executable,'-c','import time;time.sleep(1.0)'],stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        identity={'pid':process.pid,'signature':process_identity(process.pid),'signature_tz':'UTC'}
        class Authority:
            def __init__(self,*args):pass
            def __call__(self,loop):raise NativeProbeTimeout(identity)
            def active(self):return [identity] if process.poll() is None else []
            def wait(self):process.wait()
        with patch('lurker_lab.suites.interfaces.terminal_worker.LinuxPromptAuthority',Authority):
            terminal_worker.serve(self.root,[SECRET])
        result=read_json(self.root/'result.json')
        self.assertEqual((result['protocol_error'],result['retained'],result['prompts']),('storage-prompt-proof-unavailable',True,0))
        self.assertEqual(result['loop_proof_processes'],[identity])
        self.assertEqual(process.returncode,0);self.assertEqual(read_json(self.root/'eventual.json')['exit'],0)
        self.assert_private()

    def serve_installed_lease_control(self,outcome):
        """Mock installed admission and root observations; retain real PTY and process ownership."""
        self.root.mkdir(mode=0o700)
        source={'device':2049,'inode':123,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}
        context=linux_prompt_context('debian','open-write',str(self.image),str(self.mountpoint),self.owner,source,
                                    lease_tools={'cli_sha256':'a'*64,'helper_sha256':'b'*64})
        prefix=HIDDEN.split('image=')[0]
        code=(prefix+"tty.write(b'Enter passphrase for /dev/loop8: ');value=tty.readline();tty.write(b'\\n');raise SystemExit(0 if len(value)>16 else 9)\n"
              if outcome!='early-failure' else prefix+"tty.write(b'[sudo] password for operator: ');time.sleep(0.1)\n")
        self.binary.write_text('#!'+sys.executable+'\n'+code);self.binary.chmod(0o700)
        intent={'argv':['/usr/lib/lurker/bin/lurker','mount','--method','luks2',str(self.image),str(self.mountpoint)],
                'cwd':str(self.directory),'environment':{'HOME':str(self.directory),'PATH':'/usr/bin:/bin'},
                'prompts':['linux-open'],'deadline':utc_text(utc_now()+timedelta(seconds=5)),
                'output_policy':'withhold','storage_context':context}
        atomic_json(self.root/'intent.json',intent)
        instances=[];probes=[];test=self
        class Authority:
            def __init__(self,*args):self.retirement=None;self.calls=0;self.cli=None;instances.append(self)
            def __call__(self,*args):raise ValueError('the installed policy requires its original CLI PID')
            def prove(self,loop,pid):
                self.cli=pid
                return {'schema':1,'system':'Linux','boot':'original-boot','image':str(test.image),'source':source,'loop':loop,
                        'device':source['device'],'inode':source['inode'],'offset':0,'size_limit':0,'number':8,
                        'readonly':False,'autoclear':True,'direct_io':False,'bytes':536870912,'block_device':os.makedev(7,8),
                        'lease':{'scope':'synthetic-installed-admission-control'}}
            def finish(self):
                self.calls+=1
                with test.assertRaises(ChildProcessError):os.waitpid(self.cli,os.WNOHANG)
                if outcome=='timeout':
                    process=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import time;time.sleep(0.6)'],
                                             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    probes.append(process);raise NativeProbeTimeout({'pid':process.pid})
                helper={'schema':1,'pid':7001,'boot':'original-boot','original_start_ticks':77,
                        'state':'present' if outcome=='present' else 'absent','original_absent':outcome!='present'}
                self.retirement={'schema':1,'system':'Linux','boot':'original-boot','helper':helper}
                if outcome=='present':raise ValueError('original helper remains present')
                return self.retirement
            def retirement_complete(self):return self.retirement is not None and self.retirement['helper']['original_absent']
            def retirement_pending(self):
                return [] if self.retirement_complete() else [{'pid':7001,'boot':'original-boot','original_start_ticks':77,
                                                               'authority':'proc-start-ticks','original_absence':'unconfirmed'}]
            def active(self):
                return [{'pid':p.pid,'signature':process_identity(p.pid,'UTC'),'signature_tz':'UTC'} for p in probes if p.poll() is None]
            def wait(self):
                for process in probes:process.wait()
        original_exec=os.execve
        def inert_exec(path,argv,environment):
            # Translate only inside the unprivileged PTY child. Never replace or execute installed Lurker.
            if path!='/usr/lib/lurker/bin/lurker':os._exit(102)
            original_exec(str(self.binary),[str(self.binary),*argv[1:]],environment)
        with patch('lurker_lab.suites.interfaces.terminal_worker.LinuxPromptAuthority',Authority),patch('os.execve',new=inert_exec):
            terminal_worker.serve(self.root,[SECRET])
        self.assert_private();return read_json(self.root/'result.json'),instances[0],probes

    def test_installed_control_reports_success_only_after_original_child_reaping_and_helper_absence(self):
        result,authority,_=self.serve_installed_lease_control('absent')
        self.assertEqual((result['status'],result['exit'],result['retained'],authority.calls),('completed',0,False,1))
        self.assertTrue(result['lease_retirement']['complete']);self.assertEqual(result['loop_proof_processes'],[])

    def test_present_helper_preserves_resource_uncertainty_after_all_known_handles_finish(self):
        result,authority,_=self.serve_installed_lease_control('present')
        self.assertEqual((result['protocol_error'],result['retained'],authority.calls),('storage-lease-release-unconfirmed',True,1))
        self.assertFalse(result['lease_retirement']['complete']);self.assertFalse(result['lease_retirement']['observation']['helper']['original_absent'])
        self.assertEqual(result['loop_proof_processes'][0]['original_start_ticks'],77)
        authority.retirement['helper'].update(state='absent',original_absent=True)
        self.assertEqual(read_json(self.root/'result.json'),result)

    def test_absence_timeout_keeps_original_probe_and_first_result_after_natural_completion(self):
        result,authority,probes=self.serve_installed_lease_control('timeout')
        self.assertEqual((result['protocol_error'],result['retained'],authority.calls),('storage-lease-release-unavailable',True,1))
        self.assertEqual(len(probes),1);self.assertEqual(probes[0].returncode,0)
        self.assertEqual(read_json(self.root/'eventual.json')['exit'],0)
        self.assertFalse(result['lease_retirement']['complete']);self.assertEqual(read_json(self.root/'result.json'),result)

    def test_earlier_protocol_failure_is_preserved_and_cannot_start_a_retirement_retry(self):
        result,authority,_=self.serve_installed_lease_control('early-failure')
        self.assertEqual((result['protocol_error'],result['retained'],result['prompts'],authority.calls),('authorization-prompt',True,0,0))
        self.assertFalse(result['lease_retirement']['complete'])

    def serve_installed_create_control(self,outcome):
        """Actual private PTY and stage checks; installed/native authorities are synthetic."""
        self.root.mkdir(mode=0o700)
        context=self.context|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}
        code=(HIDDEN+'''values=[]
for prompt in (b'Enter passphrase for '+os.fsencode(pinned)+b': ',b'Verify passphrase: ',b'Enter passphrase for '+os.fsencode(stage)+b': '):
 tty.write(prompt);values.append(tty.readline())
tty.write(b'\\n')
if not (len(values[0])>16 and values[0]==values[1]==values[2]):raise SystemExit(9)
stage.rename(image)
''' if outcome!='unavailable' else HIDDEN+'''tty.write(b'Enter passphrase for '+os.fsencode(stage)+b': ')
time.sleep(0.6);marker.write_text('input' if select.select([tty],[],[],0)[0] else 'no-input')
''')
        if outcome == 'failed-format':
            code = HIDDEN + """tty.write(b'Enter passphrase for '+os.fsencode(pinned)+b': ')
tty.readline()
tty.write(b'Verify passphrase: ')
tty.readline()
tty.write(b'Permission denied')
raise SystemExit(1)
"""
        self.binary.write_text('#!'+sys.executable+'\n'+code);self.binary.chmod(0o700)
        intent={'argv':['/usr/lib/lurker/bin/lurker','create',str(self.image),'--size=512MiB'],'cwd':str(self.directory),
                'environment':{'HOME':str(self.directory),'PATH':'/usr/bin:/bin'},
                'prompts':['linux-format','linux-verify','linux-initialize'],
                'deadline':utc_text(utc_now()+timedelta(seconds=5)),'output_policy':'withhold','storage_context':context}
        atomic_json(self.root/'intent.json',intent);instances=[];test=self
        class Authority:
            def __init__(self,*args):self.retirement=None;self.calls=[];self.submissions=[];self.finishes=0;instances.append(self)
            def prove_stage(self,stage,source,pid,index, *, prompt=None):
                self.calls.append((stage,source,pid,index))
                test.assertEqual(stage,str(test.image.parent/('.lurker-vault-%06d' % (pid % 1000000))/'container'))
                test.assertEqual((source['mode'],source['bytes']),(0o100600,536870912))
                if outcome=='unavailable' and len(self.calls)==2:raise NativeProbeTimeout({'pid':5001})
            def stage_submitted(self,index):self.submissions.append(index)
            def finish(self):
                self.finishes+=1
                with test.assertRaises(ChildProcessError):os.waitpid(self.calls[0][2],os.WNOHANG)
                self.retirement={'schema':1,'system':'Linux','boot':'original-boot',
                                 'processes':{role:{'pid':7001+index,'original_absent':outcome!='present'}
                                              for index,role in enumerate(('format','initialize'))}}
                if outcome=='present':raise ValueError('original crypto process remains present')
                return self.retirement
            def finish_failed_format(self):
                test.assertEqual(self.submissions, [0, 1])
                self.retirement = {'processes': {'format': {'original_absent': True}}}
                return True
            def retirement_complete(self):return self.retirement is not None and all(v['original_absent'] for v in self.retirement['processes'].values())
            def retirement_pending(self):return [] if self.retirement_complete() else [{'pid':7001,'authority':'proc-start-ticks','original_absence':'unconfirmed'}]
            def active(self):return []
            def wait(self):pass
        original_exec=os.execve
        def inert_exec(path,argv,environment):
            if path!='/usr/lib/lurker/bin/lurker':os._exit(102)
            original_exec(str(self.binary),[str(self.binary),*argv[1:]],environment)
        with patch('lurker_lab.suites.interfaces.terminal_worker.LinuxCreatePromptAuthority',Authority),patch('os.execve',new=inert_exec):
            terminal_worker.serve(self.root,[SECRET]*3)
        self.assert_private();return read_json(self.root/'result.json'),instances[0]

    def test_failed_format_keeps_the_failure_and_releases_the_stopped_formatter(self):
        result, authority = self.serve_installed_create_control('failed-format')
        self.assertEqual((result['protocol_error'], result['exit'], result['prompts']),
                         ('incomplete-prompt-sequence', 1, 2))
        self.assertEqual(result['error_terms'], ['Permission denied'])
        self.assertEqual(authority.finishes, 0)
        self.assertFalse(result['retained'])
        self.assertTrue(result['lease_retirement']['complete'])

    def test_installed_create_control_checks_six_policy_observations_before_three_private_inputs(self):
        result,authority=self.serve_installed_create_control('absent')
        self.assertEqual((result['status'],result['exit'],result['retained']),('completed',0,False))
        self.assertEqual([call[3] for call in authority.calls],[0,0,1,1,2,2])
        self.assertEqual(authority.submissions,[0,1,2]);self.assertEqual(authority.finishes,1)
        self.assertTrue(result['lease_retirement']['complete'])

    def test_installed_create_unavailable_recheck_withholds_secret_and_preserves_first_result(self):
        result,authority=self.serve_installed_create_control('unavailable')
        self.assertEqual((result['protocol_error'],result['prompts'],result['retained']),('storage-prompt-proof-unavailable',0,True))
        self.assertEqual((authority.submissions,authority.finishes),([],0))
        self.assertEqual((self.directory/'marker.txt').read_text(),'no-input')
        self.assertEqual(read_json(self.root/'result.json'),result);self.assertEqual(read_json(self.root/'eventual.json')['exit'],0)

    def test_installed_create_present_crypto_keeps_resource_uncertainty_after_cli_reaping(self):
        result,authority=self.serve_installed_create_control('present')
        self.assertEqual((result['protocol_error'],result['retained'],authority.finishes),('storage-lease-release-unconfirmed',True,1))
        self.assertFalse(result['lease_retirement']['complete'])
