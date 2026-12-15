"""Assigned BSD VM controls for held native descriptor identities; no mounts."""

import json
import os
from pathlib import Path
import platform
import shutil
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mount_probe import NativeMountProbe, compile_mount_probe
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source


@unittest.skipUnless(platform.system() in {'FreeBSD','NetBSD','OpenBSD','DragonFly'} and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned native BSD VM is required; physical Mac excluded')
class NativeMountProbeControls(unittest.TestCase):
    def test_read_only_held_root_identity_and_plain_directory_refusal(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual(identity.system,platform.system())
        operation='mount-probe-control-'+uuid.uuid4().hex
        journal=Path.cwd()/operation;journal.mkdir(mode=0o700)
        counter,uncertain=0,False
        def query(argv):
            nonlocal counter,uncertain
            counter+=1
            try:result=native_query(journal,'control-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return {'exit':result['exit'],'stdout':Path(result['stdout']['path']).read_text(),
                    'stderr':Path(result['stderr']['path']).read_text()}
        class Transport:
            def run(self,argv):
                result=query(argv)
                if result['exit']:raise RuntimeError('native mount probe control lock failed')
                return SimpleNamespace(returncode=result['exit'],stdout=result['stdout'].encode(),stderr=result['stderr'].encode())
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation);owner=lock.acquire()
        atomic_json(journal/'owner.json',owner)
        observations=[]
        try:
            compiler=shutil.which('cc');self.assertIsNotNone(compiler)
            compiled=compile_mount_probe(journal/'native-build',str(Path(compiler).resolve()),query)
            atomic_json(journal/'compiled.json',compiled)
            def authority(path):
                request=journal/('request-'+str(counter+1)+'.json')
                atomic_json(request,{'schema':1,'path':path,'lock':owner})
                shell='request=$1; shift; exec "$@" < "$request"'
                result=query(['/bin/sh','-c',shell,'native-mount-read',str(request),identity.sudo,'-n',
                              administrator_python(),'-I','-S','-B','-c',administrator_mount_source()])
                self.assertEqual((result['exit'],result['stderr']),(0,''),result['stdout'])
                return json.loads(result['stdout'])
            probe=NativeMountProbe(compiled,authority if identity.system=='OpenBSD' else None)
            descriptor=open_mount_directory('/')
            try:
                original=probe.identity('/',descriptor)
                self.assertEqual(original,probe.identity('/',descriptor))
                self.assertNotEqual(int(original['mount_id'][5:],16),0)
                self.assertEqual(original['root']['device'],os.fstat(descriptor).st_dev)
                self.assertEqual(original['root']['inode'],os.fstat(descriptor).st_ino)
                expected={'OpenBSD':'administrator','DragonFly':'cached-device-match'}.get(identity.system,'descriptor')
                self.assertEqual(original['fsid_authority'],expected)
                observations.append(original)
                held_file=os.open('/etc/passwd',os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    self.assertEqual(probe.same_mount(held_file,original)['mount_id'],original['mount_id'])
                finally:os.close(held_file)
            finally:os.close(descriptor)
            descriptor=open_mount_directory(str(journal.resolve()))
            try:
                with self.assertRaisesRegex(ValueError,'not an exact mount'):
                    probe.identity(str(journal.resolve()),descriptor)
            finally:os.close(descriptor)
        finally:
            if not uncertain:
                lock.release();self.assertIsNone(lock.inspect())
            atomic_json(journal/('completion.json' if not uncertain else 'retained.json'),
                        {'schema':1,'state':'clean' if not uncertain else 'retained','observations':observations})
