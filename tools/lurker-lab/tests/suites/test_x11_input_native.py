"""Native XTEST delivery to an inert control window; no installed-product credit."""

import json
import os
from pathlib import Path
import platform
import subprocess
import time
import unittest

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.x11_input import x11_input_command
from lurker_lab.suites.x11_input_process import X11InputProcess
import test_x11_probe_native as controls


@unittest.skipUnless(platform.system() in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
    and all(controls.tool(name) for name in ('cc','Xvfb','xauth','xdotool')),
    'native Unix X11 and xdotool are required; Mac excluded')
class NativeX11InputControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controls.NativeX11ProbeTests.setUpClass.__func__(cls)
        cls.input_window=cls.root/'input-window'
        argv=[controls.tool('cc'),'-std=c99','-O2','-Wall','-Wextra','-Werror',
              str(Path(__file__).parents[1]/'fixtures/x11-input-window.c'),'-o',str(cls.input_window)]
        for prefix in ('/usr/X11R7','/usr/X11R6','/usr/local','/usr/pkg'):
            if (Path(prefix)/'include/X11/Xlib.h').is_file():
                argv+=['-I'+prefix+'/include','-L'+prefix+'/lib','-Wl,-rpath,'+prefix+'/lib']
        built=subprocess.run(argv+['-lX11'],capture_output=True,timeout=30)
        if built.returncode:raise AssertionError('native input-control window compilation failed')

    def setUp(self):
        self.directory=self.root/self._testMethodName;self.directory.mkdir(mode=0o700)
        self.marker=self.directory/'input-result.json'

    def launch(self,expected):
        process=subprocess.Popen([str(self.input_window),str(self.marker)],env=self.environment,
            stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        process.stdin.write(expected);process.stdin.close()
        def cleanup():
            if process.poll() is None:process.terminate()  # Inert component fixture only.
            process.wait(timeout=5)
        self.addCleanup(cleanup)
        until=time.monotonic()+5;attempt=0
        while time.monotonic()<until:
            result=subprocess.run([self.observer,'snapshot',str(process.pid),str(self.directory/('frame-'+str(attempt)+'.ppm'))],
                env=self.environment,capture_output=True,timeout=3)
            attempt+=1;value=json.loads(result.stdout)
            if result.returncode==0 and value.get('completed') is True:return process,value
            time.sleep(0.05)
        self.fail('native control window did not become available')

    def input(self,window,request):
        fresh=subprocess.run([self.observer,'identity',str(window['pid'])],env=self.environment,capture_output=True,timeout=3)
        self.assertEqual(fresh.returncode,0)
        observed=json.loads(fresh.stdout)
        self.assertEqual(observed['window'],window['window'])
        selected=controls.tool('xdotool')
        environment={key:value for key,value in self.environment.items() if key in {'PATH','DISPLAY','XAUTHORITY'}}
        child=X11InputProcess({'path':selected,'sha256':sha256_file(selected)},observed,request,
                              cwd=self.directory,environment=environment)
        self.assertTrue(child.identity['signature'])
        def drain():
            until=time.monotonic()+5
            while not child.pump(0.05):
                if time.monotonic()>=until:
                    child.process.terminate()  # Native component-control command only.
                    child.process.wait(timeout=5)
                    break
        self.addCleanup(drain)
        result=child.observe(5)
        self.assertEqual((result['status'],result['exit'],result['retained'],result['output_bytes']),('passed',0,False,0))

    def close(self,process):
        result=subprocess.run([self.observer,'close',str(process.pid)],env=self.environment,capture_output=True,timeout=3)
        self.assertEqual(result.returncode,0);self.assertEqual(process.wait(timeout=5),0)
        self.assertEqual(self.marker.stat().st_mode&0o777,0o600)
        return json.loads(self.marker.read_bytes())

    def test_private_text_and_tab_arrive_as_native_events_without_saved_secret_bytes(self):
        secret=b'Private-X11-Input-47119!_- /0123'
        process,window=self.launch(secret+b'\t')
        self.input(window,{'action':'text','text':secret});self.input(window,{'action':'key','key':'tab'})
        self.assertEqual(self.close(process),{'typed_match':True,'native_input':True,'clicks':0,'click_x':-1,'click_y':-1})
        for path in self.directory.iterdir():
            if path.is_file():self.assertNotIn(secret,path.read_bytes())

    def test_pointer_click_arrives_at_the_window_relative_position(self):
        process,window=self.launch(b'untyped-control')
        self.input(window,{'action':'click','x':20,'y':30})
        self.assertEqual(self.close(process),{'typed_match':False,'native_input':True,'clicks':1,'click_x':20,'click_y':30})

    def test_rejected_input_does_not_deliver_keys_or_clicks(self):
        process,window=self.launch(b'untyped-control')
        for request in ({'action':'text','text':b'line\nnext'},{'action':'click','x':window['width'],'y':0},
                        {'action':'key','key':'exec'}):
            with self.assertRaises(ValueError):x11_input_command(controls.tool('xdotool'),window,request)
        self.assertEqual(self.close(process),{'typed_match':False,'native_input':True,'clicks':0,'click_x':-1,'click_y':-1})


if __name__=='__main__':unittest.main()
