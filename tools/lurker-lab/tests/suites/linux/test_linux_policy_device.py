"""Disposable-device fixture controls; no installed product is executed here."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_policy_device as device


class PolicyDeviceControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.owner={'uid':os.getuid(),'boot':'original'}
        self.request={'schema':1,'lock':self.owner,'transaction':'a'*32,'action':'prepare'}
        self.enterContext(patch.object(device,'POLICY_DEVICE_BASE',str(self.root/'devices')))
        self.enterContext(patch.object(device,'guard_owner',return_value=self.owner))
        self.enterContext(patch.object(device,'root_path',side_effect=lambda value,*args:Path(value)))
        self.enterContext(patch.object(device,'root_directory',side_effect=self.directory))
        self.enterContext(patch.object(device,'save_record',side_effect=lambda path,value:Path(path).write_text(json.dumps(value))))
        self.units=self.enterContext(patch.object(device,'policy_loop_units',return_value=[73]))
        self.attach=self.enterContext(patch.object(device,'encrypted_control_attach',return_value='/dev/loop73'))
        self.release=self.enterContext(patch.object(device,'encrypted_control_release_loop'))
        self.unreferenced=self.enterContext(patch.object(device,'encrypted_control_unreferenced',return_value={'kernel_loops':0,'process_references':0}))
        self.remove=self.enterContext(patch.object(device,'remove_new_policy_loop'))
        self.node=self.enterContext(patch.object(device,'policy_device_node',return_value={'inode':17,'rdevice':os.makedev(7,73)}))
        self.writes=self.enterContext(patch.object(device,'policy_device_writes',return_value={'writes':[0]*4,'discards':[],'flushes':[]}))
        self.observer=self.enterContext(patch.object(device,'observe_linux_loop',side_effect=lambda r:
                          {'schema':1,'loop':r['loop'],'number':73,'source':r['expected_image'],
                           'readonly':False,'autoclear':False,'offset':0,'size_limit':0}))

    def directory(self,path,*args):
        Path(path).mkdir(parents=True,exist_ok=True);return Path(path)

    def test_plain_owned_source_is_bound_before_verify_and_ordinary_retirement(self):
        prepared=device.policy_device_operation(self.request);claim=prepared['claim'];image=Path(claim['image'])
        self.assertEqual(image.stat().st_size,536870912);self.assertEqual(image.stat().st_mode&0o777,0o600)
        self.assertEqual(claim['source']['uid'],os.getuid());self.assertFalse(claim['new_unit'])
        self.assertEqual(prepared['state']['status'],'ready')
        self.assertEqual(device.policy_device_operation(self.request|{'action':'verify'})['claim'],claim)
        retired=device.policy_device_operation(self.request|{'action':'retire'})
        self.assertEqual(retired['state']['status'],'retired');self.assertFalse(image.exists())
        self.release.assert_called_once_with(claim,'/dev/loop73');self.unreferenced.assert_called_once_with(claim)
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.assertEqual(self.release.call_count,1)

    def test_altered_bytes_or_write_activity_prevent_release_and_preserve_the_source(self):
        prepared=device.policy_device_operation(self.request);image=Path(prepared['claim']['image'])
        self.writes.return_value={'writes':[1,0,1,0],'discards':[],'flushes':[]}
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.writes.return_value=prepared['claim']['writes']
        with image.open('r+b') as stream:stream.write(b'changed')
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'verify'})
        self.assertTrue(image.exists());self.release.assert_not_called();self.remove.assert_not_called()

    def test_changed_node_or_backing_identity_cannot_authorize_release(self):
        device.policy_device_operation(self.request)
        self.node.return_value={'inode':18,'rdevice':os.makedev(7,73)}
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.node.return_value={'inode':17,'rdevice':os.makedev(7,73)}
        original=self.observer.side_effect;self.observer.side_effect=lambda r:original(r)|{'source':{'inode':999}}
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.release.assert_not_called()

    def test_original_preparation_cannot_repeat_and_foreign_lock_or_selector_is_rejected(self):
        device.policy_device_operation(self.request)
        with self.assertRaises(ValueError):device.policy_device_operation(self.request)
        for changed in ({'loop':'/dev/loop0'},{'image':'/dev/sda'},{'schema':True},{'transaction':'../foreign'}):
            with self.assertRaises(ValueError):device.policy_device_operation(self.request|changed)
        self.assertEqual(self.attach.call_count,1)
        path=self.root/'devices'/('a'*32)/'intent.json'
        value=json.loads(path.read_text());value['lock']={'uid':0};path.write_text(json.dumps(value))
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.release.assert_not_called()

    def test_retirement_failure_cannot_replay_an_ordinary_detach(self):
        prepared=device.policy_device_operation(self.request)
        self.unreferenced.side_effect=ValueError('original source still referenced')
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.assertEqual(device.policy_device_operation(self.request|{'action':'inspect'})['state']['status'],'retiring')
        with self.assertRaises(ValueError):device.policy_device_operation(self.request|{'action':'retire'})
        self.assertEqual(self.release.call_count,1);self.assertTrue(Path(prepared['claim']['image']).exists())


class FrozenPolicyDeviceControls(unittest.TestCase):
    def test_write_counters_include_discard_and_flush_and_reject_inflight_or_unknown_layouts(self):
        raw=b'0 0 0 0 1 2 3 4 0 0 0 5 6 7 8 9 10\n'
        with patch('pathlib.Path.read_bytes',return_value=raw):
            self.assertEqual(device.policy_device_writes('/dev/loop73'),
                             {'writes':[1,2,3,4],'discards':[5,6,7,8],'flushes':[9,10]})
        for raw in (b'0 '*10,b'0 '*8+b'1 0 0',b'0 '*10+b'unknown'):
            with patch('pathlib.Path.read_bytes',return_value=raw),self.assertRaises(ValueError):
                device.policy_device_writes('/dev/loop73')

    def test_only_a_new_original_inactive_loop_can_be_removed_once_without_force(self):
        claim={'new_unit':False,'node':{'inode':17},'loop':{'loop':'/dev/loop73','number':73}}
        with patch('os.open',return_value=9) as opened,patch('os.close') as closed,patch('fcntl.ioctl') as ioctl, \
             patch.object(device,'policy_device_node',return_value=claim['node']) as node,patch('pathlib.Path.exists',return_value=False):
            device.remove_new_policy_loop(claim);opened.assert_not_called();ioctl.assert_not_called()
            device.remove_new_policy_loop(claim|{'new_unit':True})
            ioctl.assert_called_once_with(9,0x4c81,73);closed.assert_called_once_with(9)
            node.return_value={'inode':18}
            with self.assertRaises(ValueError):device.remove_new_policy_loop(claim|{'new_unit':True})
            self.assertEqual(ioctl.call_count,1)

    def test_fixed_stdlib_program_rejects_unknown_input_before_any_device_action(self):
        source=device.administrator_policy_device_source();compile(source,'<policy-device>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','cryptsetup','/dev/sda'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,result.stderr),(1,b''));self.assertEqual(json.loads(result.stdout)['state'],'refused')
