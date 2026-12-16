"""Native E11 worker control with an explicit inert installed-CLI boundary."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.cases import Case
from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.packages.elf_runtime import observe_elf, runtime_manifest
from lurker_lab.suites.file_crypto.file_dependencies import file_dependencies
from lurker_lab.suites.file_crypto.file_dependencies_recipe import file_dependencies_recipe
from lurker_lab.suites.file_crypto.isolation_authority import administrator_python
from lurker_lab.suites.file_crypto.isolation_input import public_input_packet
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.recipes.native_inputs import NativeInputs as BuildInputs
from test_schema import plan


@unittest.skipUnless(all(os.environ.get(name) for name in ('LURKER_LAB_ISOLATION_HOST','LURKER_LAB_FILE_TOOLS','LURKER_LAB_PUBLIC_INPUT')),
                     'native host, file tools, and pinned public input were not explicitly assigned')
class NativeFileDependencyAdapterControls(unittest.TestCase):
    def test_both_worker_variants_use_real_runtime_and_root_ownership_with_an_inert_cli(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_text()))
        self.assertNotEqual(identity.system,'Darwin')
        selected = json.loads(Path(os.environ['LURKER_LAB_FILE_TOOLS']).read_text())
        fixture = Path(os.environ['LURKER_LAB_PUBLIC_INPUT'])
        public_input_packet(fixture.read_bytes())
        operation = 'file-adapter-control-'+uuid.uuid4().hex
        journal = Path.cwd()/operation
        journal.mkdir(mode=0o700)
        counter, uncertain = 0, False
        def command(argv):
            nonlocal counter, uncertain
            counter += 1
            try:
                result = native_query(journal,'control-'+str(counter),argv,timeout=60,limit=2*1024*1024)
            except BaseException:
                uncertain = True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result = command(argv)
                if result.returncode:
                    raise RuntimeError('native worker-control machine-lock operation failed')
                return result
        lock = HostLock(Transport(),identity,uuid.uuid4().hex,operation)
        owner = lock.acquire()
        atomic_json(journal/'owner.json',owner)
        cases, state, outcomes = [], {}, []
        try:
            compiler = shutil.which('cc')
            self.assertIsNotNone(compiler)
            binary = journal/'inert-cli'
            source = Path(__file__).resolve().parents[2]/'fixtures/isolation-case.c'
            compiled = command([str(Path(compiler).resolve()),'-DPUBLIC_INPUT_BYTES='+str(BITCOIN['bytes']),str(source),'-o',str(binary)])
            self.assertEqual(compiled.returncode,0)
            binary.chmod(0o755)
            # Change only the new inert fixture's owner. No installed path is
            # created or changed, and this executable is never run as root.
            rootify = '''import os,pathlib,stat,sys
path=pathlib.Path(sys.argv[1]);uid=int(sys.argv[2])
assert path.resolve(strict=True)==path
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
try:
 info=os.fstat(fd)
 assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o755
 os.fchown(fd,0,0)
finally:os.close(fd)
'''
            rooted = command([identity.sudo,'-n',administrator_python(identity.system),'-I','-S','-B','-c',rootify,str(binary),str(identity.uid)])
            self.assertEqual(rooted.returncode,0)
            original = observe_elf(str(binary))
            self.assertEqual(original['identity']['uid'],0)
            entry = {'Linux':'/usr/lib/lurker/bin/lurker','NetBSD':'/usr/pkg/bin/lurker'}.get(identity.system,'/usr/local/bin/lurker')
            installed = {'path':entry,'sha256':original['sha256'],'layout':'netbsd' if identity.system=='NetBSD' else 'linux' if identity.system=='Linux' else 'pkg',
                         'files':{str(binary).lstrip('/'):{'sha256':original['sha256'],'executable':True}}}
            state['installed'] = installed
            inputs = BuildInputs(Path.cwd(),{'commit':'1'*40,'tree':'2'*40},
                {'python':sys.executable,'gpg':selected['gpg'],'openssl':selected['openssl']},
                {'HOME':str(journal),'PATH':'/usr/local/bin:/usr/pkg/bin:/usr/bin:/bin'},1)
            def installed_observation(expected,**kwargs):
                self.assertEqual(expected,installed['files'])
                current = observe_elf(str(binary))
                return {'bytes_match':current==original,'admin_owned':current['identity']['uid']==0
                        and stat.S_IMODE(current['identity']['mode'])==0o755}
            def installed_boundary(case,unused):
                case.artifact_sha256 = original['sha256']
                observed = installed_observation(installed['files'])
                case.add_evidence('inert-installed-boundary',{'scope':'native harness control only','source':str(binary),**observed})
                case.check('installed-artifact-match',observed['bytes_match'] and observed['admin_owned'])
                return entry
            def manifest_boundary(executable,system,query):
                result = runtime_manifest(str(binary) if executable==entry else executable,system,query)
                if executable==entry:
                    source_entry = result['entry']
                    result['entry'] = entry
                    result['files'] = [record|{'path':entry} if record['path']==source_entry else record for record in result['files']]
                return result
            for missing in ('gnupg','openssl'):
                recipe = file_dependencies_recipe(identity.host_id,missing)
                row = {name:recipe[name] for name in ('key','id','host','suite','requires')}
                row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[item['id'] for item in recipe['assertions']])
                frozen = plan()
                frozen.update(round=operation,created=utc_text(utc_now()),deadline=utc_text(utc_now()+timedelta(minutes=15)),
                              hosts=[identity.host_id],plan=[row])
                plan_sha = hashlib.sha256(json_bytes(frozen)).hexdigest()
                case = Case(frozen,row,recipe,plan_sha,journal/'results',journal/'cases',original['sha256'])
                cases.append(case)
                with patch('lurker_lab.suites.file_crypto.file_dependencies.installed_candidate',side_effect=installed_boundary), \
                     patch('lurker_lab.suites.file_crypto.file_dependencies.observe_files',side_effect=installed_observation), \
                     patch('lurker_lab.suites.file_crypto.isolation_runtime.runtime_manifest',side_effect=manifest_boundary):
                    outcome = case.run(lambda current:file_dependencies(current,inputs,identity,state,fixture,owner))
                outcomes.append({'key':outcome['key'],'status':outcome['status'],'cleanup':outcome['cleanup'],
                                 'first_failure':next((step['id'] for step in outcome['steps'] if step['status']=='FAIL'),None)})
                atomic_json(journal/'outcomes.json',{'scope':'inert native worker-adapter control; no installed Lurker qualification',
                                                   'outcomes':outcomes,'transactions':state.get('file_isolations',{})})
                self.assertEqual((outcome['status'],outcome['cleanup'],len(outcome['steps'])),('PASS','clean',27),outcomes[-1])
            self.assertEqual(observe_elf(str(binary)),original)
            self.assertEqual(len(state['file_isolations']),2)
            self.assertEqual({value['phase'] for value in state['file_isolations'].values()},{'retired'})
        finally:
            clean = not uncertain and all(case.cleanup in {'clean','not-needed'} and not case.retained for case in cases)
            if clean:
                lock.release()
                self.assertIsNone(lock.inspect())
            atomic_json(journal/('completion.json' if clean else 'retained.json'),
                        {'schema':1,'state':'clean' if clean else 'retained','transactions':state.get('file_isolations',{}),'outcomes':outcomes})
