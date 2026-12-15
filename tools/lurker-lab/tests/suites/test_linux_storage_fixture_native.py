"""Real assigned Linux VM path ownership; no installed application invocation."""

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
from lurker_lab.suites.linux.linux_storage_fixture import administrator_storage_fixture_source
from lurker_lab.common.checks.native_probe import native_query


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeInstalledStorageFixtureControls(unittest.TestCase):
    def test_private_caller_leaves_preserve_unbound_files_and_retire_only_after_observed_empty(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system,identity.uid),('Linux',os.getuid()))
        journal=Path.cwd()/('storage-fixture-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;uncertain=False
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:result=native_query(journal,'native-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result=command(argv)
                if result.returncode:raise RuntimeError('installed storage fixture native lock failed')
                return result
        owner_lock=HostLock(Transport(),identity,uuid.uuid4().hex,'storage-fixture-native-'+uuid.uuid4().hex)
        owner=owner_lock.acquire();atomic_json(journal/'owner.json',owner)
        transaction=uuid.uuid4().hex;claim=None;retired=False
        def operation(action):
            nonlocal uncertain
            packet=journal/('request-'+str(counter+1)+'.json')
            atomic_json(packet,{'schema':1,'lock':owner,'transaction':transaction,'action':action})
            uncertain=True
            result=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','storage-fixture',str(packet),
                            identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',administrator_storage_fixture_source()])
            self.assertEqual(result.stderr,b'');value=json.loads(result.stdout);uncertain=False
            atomic_json(journal/('response-'+action+'-'+str(counter)+'.json'),value)
            return result.returncode,value
        try:
            code,value=operation('prepare');self.assertEqual(code,0,value);claim=value['claim']
            self.assertEqual(value['state']['status'],'prepared')
            self.assertFalse(Path(claim['image']).exists())
            for name in ('source_parent','mountpoint'):
                info=Path(claim[name]).stat();self.assertEqual((info.st_uid,info.st_gid,info.st_mode&0o777),(os.getuid(),os.getgid(),0o700))
                with self.assertRaises(PermissionError):os.rename(claim[name],claim[name]+'-replaced')
            image=Path(claim['image']);image.write_bytes(b'inert-owned-control');image.chmod(0o600)
            code,value=operation('retire');self.assertEqual((code,value['state']),(1,'refused'))
            self.assertEqual(image.read_bytes(),b'inert-owned-control')
            code,value=operation('bind-source');self.assertEqual((code,value['state']),(1,'refused'))
            image.unlink()  # Only this login user's inert control bytes, never an encrypted or uncertain source.
            code,value=operation('retire');self.assertEqual(code,0,value);retired=value['state']['status']=='retired'
            self.assertTrue(retired)
            self.assertFalse(Path(claim['source_parent']).exists());self.assertFalse(Path(claim['mountpoint']).exists())
        finally:
            if retired and not uncertain:
                owner_lock.release();self.assertIsNone(owner_lock.inspect())
            atomic_json(journal/('completion.json' if retired and not uncertain else 'retained.json'),
                        {'schema':1,'scope':'native-installed-storage-fixture-control','lock':owner,
                         'transaction':transaction,'state':'clean' if retired and not uncertain else 'retained',
                         'claim':claim,'retired':retired})
        self.assertTrue(retired);self.assertFalse(uncertain)
