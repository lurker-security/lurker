"""Shared assigned VM control; root fixture and original process ownership stay mandatory."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sys
from types import SimpleNamespace
import uuid
import zipfile

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.file_crypto.isolation_authority import administrator_python
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.storage.payload_fixture_program import administrator_payload_control_source
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import payload_expectations


def native_payload_control(self, profile):
    identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
    self.assertEqual(identity.system,platform.system());self.assertNotEqual(identity.host_id,'macos')
    if profile != 'sqlite-v1':self.assertEqual(len(load_payload_inputs(os.environ['LURKER_LAB_STORAGE_INPUTS'])),4)
    operation='payload-control-'+uuid.uuid4().hex
    work=Path.cwd()/operation;work.mkdir(mode=0o700)
    for name in ('home','tmp'):(work/name).mkdir(mode=0o700)
    source=Path(__file__).resolve().parents[2]/'src/lurker_lab'
    package=work/'tools.zip'
    with zipfile.ZipFile(package,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob('*')):
            if path.is_file() and '__pycache__' not in path.parts:
                archive.write(path,'lurker_lab/'+str(path.relative_to(source)))
    package.chmod(0o600)
    manifest=work/'manifest.json'
    compiler=shutil.which('cc');self.assertIsNotNone(compiler)
    atomic_json(manifest,{'schema':1,'uid':identity.uid,'system':identity.system,
                         'inputs':os.environ.get('LURKER_LAB_STORAGE_INPUTS',str(work/'unused-inputs')),'journal':str(work/'worker'),
                         'compiler':str(Path(compiler).resolve()),'sudo':identity.sudo,'profile':profile})
    counter,uncertain,retired=0,False,False
    def command(argv):
        nonlocal counter,uncertain
        counter+=1
        try:result=native_query(work,'control-'+str(counter),argv,timeout=300,limit=1024*1024)
        except BaseException:
            uncertain=True
            raise
        return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                               stderr=Path(result['stderr']['path']).read_bytes())
    class Transport:
        def run(self,argv):
            result=command(argv)
            if result.returncode:raise RuntimeError('native mounted payload control lock failed')
            return result
    lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation);owner=lock.acquire()
    atomic_json(work/'owner.json',owner)
    transaction=uuid.uuid4().hex
    base={'schema':1,'transaction':transaction,'lock':owner}
    worker={'python':str(Path(sys.executable).resolve()),'tools':str(package),'manifest':str(manifest),
            'tools_sha256':hashlib.sha256(package.read_bytes()).hexdigest(),
            'manifest_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest()}
    atomic_json(work/'transaction.json',base|{'worker':worker})
    source=administrator_payload_control_source(identity.system)
    def request(action):
        path=work/('request-'+action+'-'+str(counter+1)+'.json')
        atomic_json(path,base|{'action':action}|({'worker':worker} if action=='run' else {}))
        shell='request=$1; shift; exec "$@" < "$request"'
        observed=command(['/bin/sh','-c',shell,'payload-control',str(path),identity.sudo,'-n',
                          administrator_python(identity.system),'-I','-S','-B','-c',source])
        value=json.loads(observed.stdout)
        atomic_json(work/('response-'+action+'-'+str(counter)+'.json'),{'exit':observed.returncode,'result':value})
        if observed.stderr:raise ValueError('protected payload control emitted a diagnostic')
        return observed,value
    try:
        observed,value=request('run')
        retired=value.get('state')=='retired' and value.get('root_absent') is True
        self.assertEqual((observed.returncode,value.get('state'),value.get('control_pass')),(0,'retired',True),value)
        result=value['worker']
        self.assertEqual((result['scope'],result['product_qualification']),('native-harness-control',False))
        self.assertEqual((result['uid'],result['gid']),(identity.uid,os.getgid()))
        self.assertFalse(set(result['groups'])-{os.getgid()})
        self.assertTrue(result['native_children_terminal'])
        self.assertEqual(result['profile'],profile)
        if profile in {'namespace-v1','privacy-v1'}:
            namespace=result['namespace']
            self.assertEqual((namespace['status'],len(namespace['actions'])),('PASS',14))
            self.assertTrue(namespace['protected_unchanged'])
            self.assertFalse(namespace['namespace_directory_remaining'])
            self.assertEqual(namespace['protected_before'],namespace['protected_after'])
        if profile=='privacy-v1':
            privacy=result['privacy']
            self.assertEqual((privacy['status'],privacy['scope']),('PASS','native-memory-fixture-privacy-control'))
            self.assertFalse(privacy['product_qualification'])
            self.assertNotIn(privacy['identity']['uid'],(0,identity.uid))
            self.assertEqual(privacy['identity']['uid'],privacy['identity']['euid'])
            self.assertTrue(privacy['identity']['parent_traversed'])
            self.assertTrue(privacy['original_child_absent'] and privacy['worker_exited_zero'] and privacy['mount_unchanged'])
            self.assertEqual(len(privacy['identity']['observations']),3)
            self.assertTrue(all(not row['opened'] and row['errno'] in {1,13} for row in privacy['identity']['observations']))
        counts=(14,18,9)
        if profile=='sqlite-v1':
            from lurker_lab.suites.storage.mounted_sqlite import sqlite_mount_actions
            counts=tuple(len(sqlite_mount_actions(phase)) for phase in ('write','append','verify'))
        original=None
        for phase,count,receipt in zip(('write','append','verify'),counts,result['phases'],strict=True):
            self.assertEqual((receipt['phase'],receipt['status'],len(receipt['actions'])),(phase,'PASS',count))
            if profile=='sqlite-v1':
                self.assertEqual([entry['id'] for entry in receipt['actions']],list(sqlite_mount_actions(phase)))
                self.assertTrue(receipt['sql']['connection_closed'])
                if original is not None:self.assertEqual(receipt['profile_identity'],original)
                original=receipt['profile_identity']
            else:
                for name,expected in payload_expectations(phase).items():
                    self.assertEqual({key:receipt['files'][name][key] for key in expected},expected)
    finally:
        if not retired and not uncertain:
            # A failed control keeps its first evidence. This separately
            # journaled retirement still requires the original reaped
            # worker, drained native children and unchanged native lease.
            observed,state=request('inspect')
            if observed.returncode==0 and state.get('state')=='absent' and state.get('root_absent') is True:
                retired=True
            elif observed.returncode==0:
                observed,state=request('retire')
                retired=observed.returncode==0 and state.get('state')=='retired' and state.get('root_absent') is True
        if retired and not uncertain:
            lock.release();self.assertIsNone(lock.inspect())
        atomic_json(work/('completion.json' if retired and not uncertain else 'retained.json'),
                    {'schema':1,'state':'clean' if retired and not uncertain else 'retained',
                     'transaction':transaction,'root_retired':retired,'lock':owner})
