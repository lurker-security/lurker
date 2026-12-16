"""Assigned VM controls: real storage observers and an inert helper boundary."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.cases import Case
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.helper_protocol import DECODE_DIAGNOSTIC, INVALID_REQUEST, helper_capabilities
from lurker_lab.suites.interfaces.helper_recipe import helper_smoke_recipe
from lurker_lab.suites.interfaces.helper_smoke import helper_smoke
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.common.recipes.native_inputs import NativeInputs as BuildInputs
from test_schema import plan


@unittest.skipUnless(os.environ.get('LURKER_LAB_ISOLATION_HOST') and platform.system() != 'Darwin',
                     'an assigned native VM and noninteractive sudo are required; physical Mac excluded')
class NativeHelperSmokeControls(unittest.TestCase):
    def test_passing_and_failed_helper_receipts_use_real_native_inventories_and_original_lock(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual(identity.system,platform.system())
        self.assertNotEqual(identity.host_id,'macos')
        operation='helper-control-'+uuid.uuid4().hex
        journal=Path.cwd()/operation
        journal.mkdir(mode=0o700)
        counter,uncertain=0,False
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:
                result=native_query(journal,'control-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True
                raise
            return SimpleNamespace(returncode=result['exit'],stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self,argv):
                result=command(argv)
                if result.returncode:
                    raise RuntimeError('native helper-control lock operation failed')
                return result
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,operation)
        owner=lock.acquire()
        atomic_json(journal/'owner.json',owner)
        cases,outcomes=[],[]
        try:
            archive=journal/'suite.zip'
            packaged=package_tools(archive)
            inputs=BuildInputs(Path.cwd(),{'commit':'1'*40,'tree':'2'*40},{'python':sys.executable},
                               {'PATH':'/usr/local/bin:/usr/pkg/bin:/usr/bin:/bin'},1,
                               tools_archive=archive,tools_sha256=packaged['sha256'])
            for variant in ('pass','wrong-os','accepted-invalid'):
                binary=journal/('inert-helper-'+variant)
                caps=helper_capabilities('Linux' if identity.system!='Linux' else 'FreeBSD') if variant=='wrong-os' else helper_capabilities(identity.system)
                error=DECODE_DIAGNOSTIC+'key must be a string at line 1 column 2'
                refusal={'ok':False,'logs':[{'level':'error','message':error}],'error':error}
                if variant=='accepted-invalid':
                    refusal={'ok':True,'logs':[],'error':None}
                body=('import json,sys\n'
                      "if sys.argv[1:]==['capabilities']: print("+repr(json.dumps(caps))+');raise SystemExit(0)\n'
                      "assert sys.argv[1:]==['run']\nassert sys.stdin.buffer.read()=="+repr(INVALID_REQUEST)+'\n'
                      'print('+repr(json.dumps(refusal))+')\n')
                binary.write_text('#!'+sys.executable+'\n'+body)
                binary.chmod(0o755)
                original=hashlib.sha256(binary.read_bytes()).hexdigest()
                recipe=helper_smoke_recipe(identity.host_id)
                row={name:recipe[name] for name in ('key','id','host','suite','requires')}
                row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),assertions=[v['id'] for v in recipe['assertions']])
                frozen=plan()
                frozen.update(round=operation,hosts=[identity.host_id],plan=[row],created=utc_text(utc_now()),
                              deadline=utc_text(utc_now()+timedelta(minutes=10)))
                case=Case(frozen,row,recipe,hashlib.sha256(json_bytes(frozen)).hexdigest(),
                          journal/variant/'results',journal/variant/'work')
                cases.append(case)
                def unchanged(*args):
                    same=hashlib.sha256(binary.read_bytes()).hexdigest()==original
                    return {'bytes_match':same,'admin_owned':True}
                def admitted(current,_):
                    current.artifact_sha256=original
                    current.add_evidence('inert-helper-boundary',{'scope':'harness control only; no B05 or installed product credit',
                                                                'path':str(binary),'sha256':original})
                    current.check('installed-artifact-match',unchanged()['bytes_match'])
                    current.check('installed-helper-admitted',True)
                    return str(binary)
                with patch('lurker_lab.suites.interfaces.helper_smoke.installed_helper',side_effect=admitted), \
                     patch('lurker_lab.suites.interfaces.helper_smoke.installed_package_unchanged',side_effect=unchanged):
                    outcome=case.run(lambda current:helper_smoke(current,inputs,identity,{}))
                summary={'variant':variant,'status':outcome['status'],'cleanup':outcome['cleanup'],
                         'first_failure':next((v['id'] for v in outcome['steps'] if v['status']=='FAIL'),None)}
                outcomes.append(summary)
                atomic_json(journal/'outcomes.json',{'scope':'native harness controls with inert helper; no installed Lurker qualification','outcomes':outcomes})
                expected=('PASS',None) if variant=='pass' else ('FAIL','capabilities-match' if variant=='wrong-os' else 'invalid-request-refused')
                self.assertEqual((summary['status'],summary['first_failure']),expected,summary)
                self.assertEqual(outcome['cleanup'],'clean',summary)
                self.assertFalse(case.retained)
                self.assertTrue(unchanged()['bytes_match'])
        finally:
            clean=not uncertain and all(case.cleanup in {'clean','not-needed'} and not case.retained for case in cases)
            if clean:
                lock.release()
                self.assertIsNone(lock.inspect())
            atomic_json(journal/('completion.json' if clean else 'retained.json'),
                        {'schema':1,'state':'clean' if clean else 'retained','outcomes':outcomes})
