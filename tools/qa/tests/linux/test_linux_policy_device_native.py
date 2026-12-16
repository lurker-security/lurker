"""Exercise the actual disposable block fixture; no Lurker acceptance credit."""

import json
import os
from pathlib import Path
import platform
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.linux.linux_guard import administrator_python
from lurker_lab.suites.linux.linux_policy_device import administrator_policy_device_source
from lurker_lab.suites.linux.linux_state import storage_state
from lurker_lab.common.checks.native_probe import native_query


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativePolicyDeviceControls(unittest.TestCase):
    def test_owned_plain_loop_preserves_bytes_and_counters_and_retires_without_a_remaining_device(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system,identity.uid),('Linux',os.getuid()))
        self.assertTrue(Path('/dev/loop-control').exists())
        journal=Path.cwd()/('policy-device-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;uncertain=False;retired=False;claim=None
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:result=native_query(journal,'native-'+str(counter),argv,timeout=60,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result=command(argv)
                if result.returncode:raise RuntimeError('native policy fixture lock failed')
                return result
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'policy-device-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner);transaction=uuid.uuid4().hex
        def operation(action,**extra):
            nonlocal uncertain
            packet=journal/('request-'+str(counter+1)+'.json')
            atomic_json(packet,{'schema':1,'lock':owner,'transaction':transaction,'action':action}|extra)
            uncertain=True
            result=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','policy-device',str(packet),
                            identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',administrator_policy_device_source()])
            self.assertEqual(result.stderr,b'');value=json.loads(result.stdout);uncertain=False
            atomic_json(journal/('response-'+action+'-'+str(counter)+'.json'),value)
            return result.returncode,value
        before=storage_state()
        try:
            code,value=operation('prepare');self.assertEqual(code,0,value);claim=value['claim']
            self.assertEqual(value['state']['status'],'ready');self.assertEqual(claim['source']['bytes'],536870912)
            self.assertEqual(claim['source']['uid'],os.getuid());self.assertEqual(claim['node']['uid'],0)
            self.assertEqual(claim['node']['rdevice'],os.makedev(7,claim['loop']['number']))
            with self.assertRaises(PermissionError):Path(claim['image']).open('rb')
            code,value=operation('verify');self.assertEqual(code,0,value);self.assertEqual(value['claim'],claim)
            code,value=operation('verify',loop='/dev/sda');self.assertEqual((code,value['state']),(1,'refused'))
            code,value=operation('retire');self.assertEqual(code,0,value);retired=value['state']['status']=='retired'
            self.assertEqual(value['state']['release']['kernel_loops'],0)
            self.assertEqual(value['state']['release']['process_references'],0)
            self.assertEqual(storage_state(),before)
        finally:
            if retired and not uncertain:lock.release()
            atomic_json(journal/('completion.json' if retired and not uncertain else 'retained.json'),
                        {'schema':1,'scope':'native-policy-device-fixture-control','lock':owner,'transaction':transaction,
                         'state':'clean' if retired and not uncertain else 'retained','claim':claim,'retired':retired})
        self.assertTrue(retired);self.assertFalse(uncertain)
