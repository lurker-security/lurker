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

from lurker_lab.common.jobs import process_identity
from lurker_lab.suites import native_probe
from lurker_lab.suites.commands import utc_now,utc_text
from lurker_lab.suites.storage_prompt_authority import LinuxPromptAuthority
from lurker_lab.suites.storage_prompts import linux_prompt_context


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
        self.python=self.enterContext(patch('lurker_lab.suites.storage_prompt_authority.administrator_python',return_value='/usr/bin/python3.13'))
        self.enterContext(patch('lurker_lab.suites.storage_prompt_authority.root_path',side_effect=lambda p:Path(p)))
        self.query=self.enterContext(patch('lurker_lab.suites.native_probe.native_query',side_effect=self.observation))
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

    def test_create_context_wrong_caller_or_shared_journal_refuses_before_dispatch(self):
        create=linux_prompt_context('debian','create','/owned/image','/protected/mount',self.context['lock'])
        with self.assertRaises(ValueError):LinuxPromptAuthority(create,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        with patch('os.geteuid',return_value=0):
            with self.assertRaises(ValueError):LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):LinuxPromptAuthority(self.context,self.root,utc_text(utc_now()+timedelta(seconds=30)))
        self.query.assert_not_called()
