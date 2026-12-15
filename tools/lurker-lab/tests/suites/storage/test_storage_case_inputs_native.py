"""Real pinned-byte materialization on an assigned VM; no installed product execution."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import platform
import unittest
import uuid

from lurker_lab.common.records import atomic_json,json_bytes
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.cases import Case
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


@unittest.skipUnless(os.environ.get('LURKER_LAB_ISOLATION_HOST') and os.environ.get('LURKER_LAB_STORAGE_INPUTS'),
                     'an assigned VM and all four real pinned inputs are required')
class NativeStorageCaseInputs(unittest.TestCase):
    def test_all_real_frozen_inputs_materialize_without_links_changes_or_product_dispatch(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertNotEqual(identity.host_id,'macos');self.assertEqual((identity.uid,identity.system),(os.getuid(),platform.system()))
        data=load_payload_inputs(os.environ['LURKER_LAB_STORAGE_INPUTS']);pins=storage_sources()
        root=Path.cwd()/('storage-inputs-control-'+uuid.uuid4().hex);root.mkdir(mode=0o700)
        archive=root/'archive';(archive/'fixtures').mkdir(mode=0o700,parents=True)
        lock={'schema':1,'kind':'qualification','payloads':{}}
        for name,pin in pins.items():
            path=archive/'fixtures'/pin['sha256'];path.write_bytes(data[name]);path.chmod(0o600)
            lock['payloads'][name]={key:pin[key] for key in ('url','bytes','sha256')}
            lock['payloads'][name].update(available=True,path='fixtures/'+pin['sha256'],problem=None)
        atomic_json(archive/'fixtures.json',lock)
        recipe=storage_smoke_recipe(identity.host_id,'S03')
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),
                 'assertions':[step['id'] for step in recipe['assertions']]}
        case=Case({'deadline':utc_text(utc_now()+timedelta(seconds=600)),'fixtures_sha256':hashlib.sha256(json_bytes(lock)).hexdigest()},
                  planned,recipe,'1'*64,root/'facts',root/'work')
        # This control exercises only the input assertion. It does not publish
        # an installed-product terminal receipt or claim package admission.
        case.check('installed-artifact-match',True)
        target=prepare_storage_case_inputs(case,archive)
        self.assertEqual(load_payload_inputs(str(target)),data)
        for name,pin in pins.items():
            self.assertEqual((target/name).stat().st_mode&0o777,0o600)
            self.assertNotEqual((target/name).stat().st_ino,(archive/'fixtures'/pin['sha256']).stat().st_ino)
            self.assertEqual((archive/'fixtures'/pin['sha256']).read_bytes(),data[name])
        atomic_json(root/'completion.json',{'schema':1,'scope':'native-storage-input-control','product_qualification':False,
                    'status':'PASS','inputs':pins,'source_unchanged':True,'private_copies':True,'product_dispatches':0})
