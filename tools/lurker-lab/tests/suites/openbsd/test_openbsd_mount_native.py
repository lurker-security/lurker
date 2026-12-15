"""Read-only OpenBSD FSID authority controls under the actual VM host lock."""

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
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source


@unittest.skipUnless(platform.system()=='OpenBSD' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned native OpenBSD VM is required')
class NativeOpenBsdMountAuthorityControls(unittest.TestCase):
    def test_positive_fsid_requires_the_original_owner_and_an_exact_live_mount(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual(identity.system,'OpenBSD')
        operation='mount-observer-control-'+uuid.uuid4().hex
        journal=Path.cwd()/operation;journal.mkdir(mode=0o700)
        counter,uncertain=0,False
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:result=native_query(journal,'control-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result=command(argv)
                if result.returncode:raise RuntimeError('native mount observer control lock failed')
                return result
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation);owner=lock.acquire()
        atomic_json(journal/'owner.json',owner)
        observations=[]
        try:
            for variant,path,selected in (('original','/',owner), ('plain-directory',str(journal.resolve()),owner),
                                           ('foreign-owner','/',owner|{'token':uuid.uuid4().hex})):
                request=journal/(variant+'-request.json')
                atomic_json(request,{'schema':1,'lock':selected,'path':path})
                shell='request=$1; shift; exec "$@" < "$request"'
                result=command(['/bin/sh','-c',shell,'native-mount-read',str(request),identity.sudo,'-n',
                                administrator_python(),'-I','-S','-B','-c',administrator_mount_source()])
                value=json.loads(result.stdout)
                self.assertEqual(result.stderr,b'')
                if variant=='original':
                    self.assertEqual(result.returncode,0,value)
                    self.assertEqual(value['root']['device'],os.stat('/').st_dev)
                    self.assertEqual(value['root']['inode'],os.stat('/').st_ino)
                    self.assertEqual((value['system'],value['mountpoint']),('OpenBSD','/'))
                    self.assertNotEqual(int(value['fsid'],16),0)
                else:
                    self.assertEqual((result.returncode,value['state']),(1,'refused'))
                observations.append({'variant':variant,'exit':result.returncode,'observation':value})
                atomic_json(journal/'observations.json',observations)
        finally:
            if not uncertain:
                lock.release();self.assertIsNone(lock.inspect())
            atomic_json(journal/('completion.json' if not uncertain else 'retained.json'),
                        {'schema':1,'state':'clean' if not uncertain else 'retained','observations':observations})
