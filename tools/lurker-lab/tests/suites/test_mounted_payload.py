"""Phase controls with declared public protocol bytes and an inert mount boundary."""

import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions, payload_journal_path, run_payload_phase
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY
from lurker_lab.suites.storage.payload_spec import PAGE_APPEND, SECOND


class MountedPayloadControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve();self.mount=self.root/'mount';self.mount.mkdir(mode=0o700)
        self.expected={'system':platform.system(),'mountpoint':str(self.mount),'readonly':False}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_identity.mounted_identity',return_value=self.expected))
        self.guard=MountGuard(str(self.mount),self.expected,os.getuid());self.addCleanup(self.guard.close)
        self.guard.check_descriptor=Mock(side_effect=lambda fd,writable=False:mount_root_metadata(os.fstat(fd)))
        # Only the inert directory fixture shares the host filesystem. Native
        # controls must use the real, different-filesystem journal admission.
        def journal_boundary(guard,value):
            if Path(value).is_relative_to(self.mount):return payload_journal_path(guard,value)
            return Path(value)
        self.enterContext(patch('lurker_lab.suites.storage.mounted_payload.payload_journal_path',side_effect=journal_boundary))
        self.inputs={name:('public protocol fixture '+name+'\n').encode() for name in ('bitcoin.pdf','ethereum.pdf','transformer.pdf','page.txt')}
        def payloads(data,phase):
            value=dict(data)
            if phase!='write':value['page.txt']+=PAGE_APPEND;value['second.txt']=SECOND
            return value
        def expected(phase):
            return {name:{'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()} for name,data in payloads(self.inputs,phase).items()}
        self.enterContext(patch('lurker_lab.suites.storage.mounted_payload.verified_payloads',side_effect=payloads))
        self.enterContext(patch('lurker_lab.suites.storage.mounted_payload.payload_expectations',side_effect=expected))

    def run_phase(self,phase,label=None):
        return run_payload_phase(self.guard,self.inputs,phase,self.root/(label or phase))

    def test_three_phases_record_all_ordered_actions_and_fixed_final_bytes(self):
        for phase,count in (('write',14),('append',18),('verify',9)):
            value=self.run_phase(phase)
            self.assertEqual((value['status'],value['first_failure'],len(value['actions'])),('PASS',None,count))
            self.assertEqual([v['id'] for v in value['actions']],list(payload_actions(phase)))
            self.assertTrue(all(v['status']=='PASS' for v in value['actions']))
            self.assertEqual(json.loads((self.root/phase/'result.json').read_bytes()),value)
            self.assertTrue((self.root/phase/'claim.json').is_file())
        path=self.mount/PAYLOAD_DIRECTORY
        self.assertEqual((path/'page.txt').read_bytes(),self.inputs['page.txt']+PAGE_APPEND)
        self.assertEqual((path/'second.txt').read_bytes(),SECOND)

    def test_journal_cannot_be_replayed_and_first_terminal_result_is_unchanged(self):
        original=self.run_phase('write')
        with self.assertRaises(FileExistsError):self.run_phase('write')
        self.assertEqual(json.loads((self.root/'write/result.json').read_bytes()),original)

    def test_freebsd_fuse_append_scans_again_after_creating_the_fifth_file(self):
        with patch.dict(self.guard.expected, {'system': 'FreeBSD', 'filesystem': 'fusefs'}):
            self.run_phase('write')
            result = self.run_phase('append')
        inventories = {action['id']: action['observation']['payload_entries'] for action in result['actions']
                       if action['id'].endswith('-inventory')}
        self.assertEqual(inventories, {'initial-inventory': 4, 'verify-inventory': 5})

    def test_invalid_inputs_fail_before_creating_any_payload_entry(self):
        with patch('lurker_lab.suites.storage.mounted_payload.verified_payloads',side_effect=ValueError('wrong pinned bytes')):
            with self.assertRaises(PayloadFailure) as caught:self.run_phase('write')
        value=caught.exception.receipt
        self.assertEqual((value['status'],value['first_failure'],len(value['actions'])),('FAIL','pinned-inputs',1))
        self.assertFalse((self.mount/PAYLOAD_DIRECTORY).exists())

    def test_corruption_fails_initial_verification_before_append_and_preserves_bytes(self):
        self.run_phase('write')
        page=self.mount/PAYLOAD_DIRECTORY/'page.txt';page.write_bytes(b'corrupt')
        with self.assertRaises(PayloadFailure) as caught:self.run_phase('append')
        self.assertEqual(caught.exception.receipt['first_failure'],'initial-page-txt')
        self.assertFalse(caught.exception.receipt['actions'][-1]['observation']['byte_match'])
        self.assertEqual(page.read_bytes(),b'corrupt')
        self.assertFalse((page.parent/'second.txt').exists())

    def test_unexpected_entries_fail_inventory_without_deleting_the_entry(self):
        self.run_phase('write')
        extra=self.mount/PAYLOAD_DIRECTORY/'unexpected';extra.write_bytes(b'owned sentinel')
        with self.assertRaises(PayloadFailure) as caught:self.run_phase('append')
        self.assertEqual(caught.exception.receipt['first_failure'],'initial-inventory')
        observation=caught.exception.receipt['actions'][-1]['observation']
        self.assertEqual(observation,{'inventory_match':False,'observed_entries':5,'expected_entries':4,
                                     'missing_expected':[],'unexpected_entries':1})
        self.assertNotIn('"unexpected"',json.dumps(caught.exception.receipt))
        self.assertEqual(extra.read_bytes(),b'owned sentinel')

    def test_sync_failure_preserves_completed_writes_and_durable_failed_prefix(self):
        with patch('lurker_lab.suites.storage.payload_files.PayloadDirectory.sync', side_effect=OSError(5, 'inert directory sync failure')):
            with self.assertRaises(PayloadFailure) as caught:self.run_phase('write')
        value=caught.exception.receipt
        self.assertEqual(value['first_failure'],'sync-payload-directory')
        self.assertEqual(value['actions'][-1]['errno'], 5)
        self.assertNotIn('inert directory sync failure', json.dumps(value))
        self.assertEqual(len(value['actions']),7)
        self.assertTrue(all((self.mount/PAYLOAD_DIRECTORY/name).exists() for name in self.inputs))
        self.assertEqual(json.loads((self.root/'write/result.json').read_bytes()),value)

    def test_journal_inside_the_tested_mount_is_refused_before_mutation(self):
        with self.assertRaisesRegex(ValueError,'outside the tested mount'):
            run_payload_phase(self.guard,self.inputs,'write',self.mount/'journal')
        self.assertEqual(list(self.mount.iterdir()),[])

    def test_non_mac_metadata_sidecar_is_not_accepted_as_a_payload_file(self):
        self.run_phase('write')
        sidecar=self.mount/PAYLOAD_DIRECTORY/'._page.txt';sidecar.write_bytes(b'\x00\x05\x16\x07public metadata')
        with patch('platform.system',return_value='Linux'),self.assertRaises(PayloadFailure) as caught:
            self.run_phase('append')
        self.assertEqual(caught.exception.receipt['first_failure'],'initial-inventory')

    def test_real_journal_admission_refuses_a_same_filesystem_alias_before_creation(self):
        journal=self.root/'outside-name'
        with self.assertRaisesRegex(ValueError,'different filesystem'):payload_journal_path(self.guard,journal)
        self.assertFalse(journal.exists())
