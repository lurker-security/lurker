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

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json,read_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.commands import utc_now,utc_text
from lurker_lab.suites.native_probe import NativeProbeTimeout
from lurker_lab.suites.storage_prompts import linux_prompt_context
from lurker_lab.suites.terminal import execute_terminal,retained_guardians
from lurker_lab.suites import terminal_worker


SECRET=b'Private-Storage-Terminal-Secret-86345'
HIDDEN='''import os,pathlib,select,sys,termios,time
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty.fileno());flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty.fileno(),termios.TCSANOW,flags)
image=pathlib.Path(sys.argv[2]);marker=image.parent/'marker.txt'
stage=image.parent/('.'+image.name+'.lurker-tmp-'+str(os.getpid())+'-1234567890123456789-0')
fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912);os.close(fd)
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

    def execute(self,code,**changes):
        self.binary.write_text('#!'+sys.executable+'\n'+code);self.binary.chmod(0o700)
        options={'prompts':['linux-format','linux-verify','linux-initialize'],'credentials':[SECRET]*3,
                 'withhold_output':True,'storage_context':self.context}|changes
        return execute_terminal([str(self.binary),'create',str(self.image),'0.5'],self.directory,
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
for prompt in (b'Enter passphrase for '+os.fsencode(stage)+b': ',b'Verify passphrase: ',b'Enter passphrase for '+os.fsencode(stage)+b': '):
 tty.write(prompt);values.append(tty.readline())
tty.write(b'\\nopaque storage output\\n')
if not (len(values[0])>16 and values[0]==values[1]==values[2]):raise SystemExit(9)
stage.rename(image)
'''
        result=self.execute(code)
        self.assertEqual((result['status'],result['exit'],result['prompts'],result['retained']),('completed',0,3,False))
        self.assertTrue(result['protocol_valid']);self.assertEqual(self.image.stat().st_size,536870912);self.assert_private()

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
            code=HIDDEN+('stage=pathlib.Path(str(stage).replace(str(os.getpid()),str(os.getpid()+1)))\n' if variant=='foreign' else '')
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
        intent={'argv':[str(self.binary),'mount','--type','luks',str(self.image),str(self.mountpoint)],'cwd':str(self.directory),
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
        with patch('lurker_lab.suites.terminal_worker.LinuxPromptAuthority',Authority):
            terminal_worker.serve(self.root,[SECRET])
        result=read_json(self.root/'result.json')
        self.assertEqual((result['protocol_error'],result['retained'],result['prompts']),('storage-prompt-proof-unavailable',True,0))
        self.assertEqual(result['loop_proof_processes'],[identity])
        self.assertEqual(process.returncode,0);self.assertEqual(read_json(self.root/'eventual.json')['exit'],0)
        self.assert_private()
