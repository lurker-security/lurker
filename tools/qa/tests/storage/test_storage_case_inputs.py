"""Small synthetic input-contract controls; no product qualification."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_directory_lifecycle import bsd_directory_lifecycle_recipe
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_recipe
from lurker_lab.suites.cases import Case,CaseBlocked,CaseFailed
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_storage_recipe
from lurker_lab.suites.dragonfly.dragonfly_preferences import dragonfly_preferences_recipe
from lurker_lab.suites.freebsd.freebsd_preferences import freebsd_preferences_recipe
from lurker_lab.suites.netbsd.netbsd_preferences import netbsd_preferences_recipe
from lurker_lab.suites.netbsd.netbsd_partition_case import netbsd_partition_recipe
from lurker_lab.suites.openbsd.openbsd_directory_reboot import openbsd_directory_reboot_recipe
from lurker_lab.suites.openbsd.openbsd_preferences import openbsd_preferences_recipe, openbsd_worker_loss_recipe
from lurker_lab.suites.storage.storage_case_inputs import bounded_storage_input,prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


class StorageCaseInputControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.archive=self.root/'archive';(self.archive/'fixtures').mkdir(mode=0o700,parents=True)
        self.content={name:('synthetic '+name+'\n').encode() for name in ('bitcoin.pdf','ethereum.pdf','transformer.pdf','page.txt')}
        self.pins={name:{'name':name,'url':'builtin:storage-page-v1' if name=='page.txt' else 'https://fixture.invalid/'+name,
                         'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data in self.content.items()}
        for module in ('storage.storage_case_inputs','fixtures','storage.payload_spec'):
            self.enterContext(patch('lurker_lab.suites.'+module+'.storage_sources',return_value=self.pins))
        self.lock={'schema':1,'kind':'qualification','payloads':{}}
        for name,pin in self.pins.items():
            self.lock['payloads'][name]={key:pin[key] for key in ('url','bytes','sha256')}
            self.lock['payloads'][name].update(available=True,path='fixtures/'+pin['sha256'],problem=None)
            path=self.archive/'fixtures'/pin['sha256'];path.write_bytes(self.content[name]);path.chmod(0o600)
        self.save_lock()
        recipe=storage_smoke_recipe('debian','S03');recipe['parameters']['inputs']=self.pins
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),
                 'assertions':[step['id'] for step in recipe['assertions']]}
        self.case=Case({'deadline':utc_text(utc_now()+timedelta(seconds=600)),'fixtures_sha256':hashlib.sha256(json_bytes(self.lock)).hexdigest()},
                       planned,recipe,'1'*64,self.root/'results',self.root/'work')
        self.case.check('installed-artifact-match',True)

    def save_lock(self):
        path=self.archive/'fixtures.json';path.write_bytes(json_bytes(self.lock));path.chmod(0o600)

    def set_reader_bundle(self):
        data = b'synthetic sealed reader bundle'
        digest = hashlib.sha256(data).hexdigest()
        for module in ('storage.storage_case_inputs', 'fixtures'):
            self.enterContext(patch.multiple('lurker_lab.suites.' + module,
                                             BUNDLE_BYTES=len(data), BUNDLE_SHA256=digest))
        path = self.archive / 'fixtures' / digest
        path.write_bytes(data)
        self.lock['reader_seeds'] = {'available': True, 'bytes': len(data), 'sha256': digest,
                                     'path': 'fixtures/' + digest, 'problem': None}
        self.save_lock()
        self.case.plan['fixtures_sha256'] = hashlib.sha256(json_bytes(self.lock)).hexdigest()
        return path

    def mac_job(self):
        from lurker_lab.suites.macos.macos_reopen import macos_reopen_recipe

        physical = self.root / 'physical'
        job = physical / 'round'
        job.mkdir(mode=0o700, parents=True)
        self.archive.rename(job / 'inputs')
        alias = self.root / 'site'
        alias.symlink_to(physical, target_is_directory=True)
        recipe = macos_reopen_recipe('apfs')
        recipe['parameters']['inputs'] = self.pins
        planned = {'host': 'macos', 'key': recipe['key'],
                   'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   'assertions': [step['id'] for step in recipe['assertions']]}
        case = Case(self.case.plan, planned, recipe, '1' * 64, self.root / 'mac-results', alias / 'round/cases')
        case.check('installed-artifact-match', True)
        self.assertEqual(case.work.parent, job / 'cases')
        return case, alias / 'round/inputs'

    def test_macos_reopen_admits_the_original_round_through_the_site_alias(self):
        case, archive = self.mac_job()
        target = prepare_storage_case_inputs(case, str(archive))
        self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, self.content)
        self.assertEqual(case.steps[-1]['status'], 'PASS')

    def test_macos_reopen_rejects_a_redirected_site_even_with_the_original_fixture_bytes(self):
        case, archive = self.mac_job()
        replacement = self.root / 'other/round'
        replacement.mkdir(mode=0o700, parents=True)
        from shutil import copytree
        copytree(archive, replacement / 'inputs')
        alias = archive.parent.parent
        alias.unlink()
        alias.symlink_to(replacement.parent, target_is_directory=True)
        with self.assertRaises(CaseFailed):
            prepare_storage_case_inputs(case, archive)
        self.assertFalse((case.work / 'storage-inputs').exists())

    def test_macos_reopen_rejects_an_input_directory_link(self):
        case, archive = self.mac_job()
        archive.rename(self.archive)
        archive.symlink_to(self.archive, target_is_directory=True)
        with self.assertRaises(CaseFailed):
            prepare_storage_case_inputs(case, archive)
        self.assertFalse((case.work / 'storage-inputs').exists())

    def test_storage_inputs_allow_verified_reader_bundle_without_materializing_it(self):
        self.set_reader_bundle()
        target = prepare_storage_case_inputs(self.case, self.archive)
        self.assertEqual(set(os.listdir(target)), set(self.content))

    def test_missing_reader_bundle_fails_storage_input_verification(self):
        self.set_reader_bundle().unlink()
        with self.assertRaises(CaseFailed):
            prepare_storage_case_inputs(self.case, self.archive)
        self.assertFalse((self.case.work / 'storage-inputs').exists())

    def test_changed_reader_bundle_fails_storage_input_verification(self):
        path = self.set_reader_bundle()
        path.write_bytes(b'x' * path.stat().st_size)
        with self.assertRaises(CaseFailed):
            prepare_storage_case_inputs(self.case, self.archive)
        self.assertFalse((self.case.work / 'storage-inputs').exists())

    def test_complete_inputs_are_verified_then_written_as_private_independent_inodes(self):
        target=prepare_storage_case_inputs(self.case,self.archive)
        self.assertEqual(set(os.listdir(target)),set(self.content))
        for name,data in self.content.items():
            self.assertEqual((target/name).read_bytes(),data);self.assertEqual((target/name).stat().st_mode&0o777,0o600)
            self.assertNotEqual((target/name).stat().st_ino,(self.archive/'fixtures'/self.pins[name]['sha256']).stat().st_ino)
        self.assertEqual(self.case.steps[-1]['id'],'pinned-inputs-match');self.assertEqual(self.case.steps[-1]['status'],'PASS')
        with self.assertRaises(ValueError):prepare_storage_case_inputs(self.case,self.archive)

    def test_desktop_recipe_requires_the_same_complete_pinned_inputs_before_storage_mutation(self):
        recipe=desktop_storage_recipe('debian');recipe['parameters']['inputs']=self.pins
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),
                 'assertions':[step['id'] for step in recipe['assertions']]}
        case=Case(self.case.plan,planned,recipe,'1'*64,self.root/'desktop-results',self.root/'desktop-work')
        self.assertEqual(planned['assertions'][:4], ['installed-artifact-match', 'installed-desktop-admitted',
                                                    'installed-helper-admitted', 'pinned-inputs-match'])
        for step in planned['assertions'][:3]:
            case.check(step, True)
        target=prepare_storage_case_inputs(case,self.archive)
        self.assertEqual({path.name:path.read_bytes() for path in target.iterdir()},self.content)
        self.assertEqual(case.steps[-1]['id'],'pinned-inputs-match')
        self.assertEqual(case.cleanup,'not-needed')

    def test_default_bsd_lifecycles_admit_the_pinned_inputs_before_backing_creation(self):
        preferences = (freebsd_preferences_recipe('cryfs'), dragonfly_preferences_recipe('cryfs'),
                       netbsd_preferences_recipe(), openbsd_preferences_recipe())
        for base in preferences:
            host = base['host']
            with self.subTest(host=host):
                recipe = bsd_directory_lifecycle_recipe(base)
                recipe['parameters']['inputs'] = self.pins
                planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                           'assertions': [step['id'] for step in recipe['assertions']]}
                case = Case(self.case.plan, planned, recipe, '1'*64, self.root / (host + '-results'),
                            self.root / (host + '-work'))
                case.check('installed-artifact-match', True)
                target = prepare_storage_case_inputs(case, self.archive)
                self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, self.content)
                self.assertEqual(case.steps[-1]['id'], 'pinned-inputs-match')
                self.assertEqual(case.cleanup, 'not-needed')

    def test_bsd_storage_and_worker_loss_cases_admit_inputs_in_their_frozen_order(self):
        recipes = (netbsd_partition_recipe(), netbsd_partition_recipe('V01'), openbsd_worker_loss_recipe(),
                   openbsd_directory_reboot_recipe(),
                   bsd_veracrypt_lifecycle_recipe('dragonflybsd', 'Y02'),
                   *(bsd_veracrypt_lifecycle_recipe(host) for host in ('freebsd', 'openbsd', 'dragonflybsd')))
        for recipe in recipes:
            with self.subTest(key=recipe['key']):
                recipe['parameters']['inputs'] = self.pins
                planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                           'assertions': [step['id'] for step in recipe['assertions']]}
                key = f"{recipe['host']}-{recipe['id']}"
                case = Case(self.case.plan, planned, recipe, '1'*64, self.root / (key + '-results'), self.root / (key + '-work'))
                for step in recipe['assertions']:
                    if step['id'] == 'pinned-inputs-match':
                        break
                    case.check(step['id'], True)
                target = prepare_storage_case_inputs(case, self.archive)
                self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()}, self.content)
                self.assertEqual(case.steps[-1]['id'], 'pinned-inputs-match')
                self.assertEqual(case.cleanup, 'not-needed')

    def test_unavailable_pdf_blocks_before_materialization_and_does_not_redefine_its_pin(self):
        record=self.lock['payloads']['ethereum.pdf'];record.update(available=False,path=None,problem='pinned-input-unavailable')
        (self.archive/'fixtures'/record['sha256']).unlink();self.save_lock()
        self.case.plan['fixtures_sha256']=hashlib.sha256(json_bytes(self.lock)).hexdigest()
        with self.assertRaises(CaseBlocked):prepare_storage_case_inputs(self.case,self.archive)
        self.assertEqual((self.case.status,self.case.reason),('BLOCKED','setup'))
        self.assertEqual(len(self.case.steps),1);self.assertFalse((self.case.work/'storage-inputs').exists())

    def test_changed_lock_or_payload_bytes_fail_the_input_assertion(self):
        path=self.archive/'fixtures'/self.pins['bitcoin.pdf']['sha256'];path.write_bytes(b'changed')
        with self.assertRaises(CaseFailed):prepare_storage_case_inputs(self.case,self.archive)
        self.assertEqual(self.case.steps[-1]['id'],'pinned-inputs-match');self.assertEqual(self.case.status,'FAIL')
        self.assertFalse((self.case.work/'storage-inputs').exists())

    def test_lock_digest_change_is_not_accepted_as_a_new_expectation(self):
        self.lock['payloads']['bitcoin.pdf']['bytes']+=1;self.save_lock()
        with self.assertRaises(CaseFailed):prepare_storage_case_inputs(self.case,self.archive)
        self.assertFalse((self.case.work/'storage-inputs').exists())

    def test_unplanned_archive_entry_is_preserved_and_refused_without_publishing_its_name(self):
        unexpected=self.archive/'fixtures'/'opaque-unplanned-name';unexpected.write_bytes(b'preserve')
        with self.assertRaises(CaseFailed):prepare_storage_case_inputs(self.case,self.archive)
        self.assertEqual(unexpected.read_bytes(),b'preserve')
        for path in self.case.result_root.rglob('*.json'):self.assertNotIn(b'opaque-unplanned-name',path.read_bytes())

    def test_fifo_and_final_symlink_refuse_without_reading_or_following(self):
        path=self.archive/'fixtures'/self.pins['bitcoin.pdf']['sha256'];path.unlink();os.mkfifo(path)
        with self.assertRaises(ValueError):bounded_storage_input(self.archive,'fixtures/'+path.name,1024)
        path.unlink();path.symlink_to(self.archive/'fixtures.json')
        with self.assertRaises(OSError):bounded_storage_input(self.archive,'fixtures/'+path.name,1024)

    def test_existing_materialization_cannot_be_replaced(self):
        target=self.case.work/'storage-inputs';target.mkdir();(target/'sentinel').write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):prepare_storage_case_inputs(self.case,self.archive)
        self.assertEqual((target/'sentinel').read_bytes(),b'preserve')
