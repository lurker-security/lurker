"""Source discovery controls; synthetic observations supply no application credit."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_cli_source import administrator_cli_source_lease_source,observe_cli_source_lease


class CliSourceDiscoveryControls(unittest.TestCase):
    def setUp(self):
        self.module='lurker_lab.suites.linux.linux_cli_source.';self.owner={'uid':1000,'boot':'original'}
        self.client={'pid':100001,'uids':[1000]*4,'boot':'original','start_ticks':700,'state':'S','namespaces':{}}
        self.helper=self.client|{'pid':100002,'uids':[0]*4,'start_ticks':701}
        self.processes={item['pid']:item for item in (self.client,self.helper)}
        self.source={'device':2049,'inode':73,'mode':0o100600,'uid':1000,'gid':1000,'links':1,'bytes':536870912}
        self.endpoint={'path':'/run/lurker-run/1000/loop-'+'a'*32+'/control.sock','uid':1000}
        self.executable={'path':'/usr/lib/lurker/bin/lurker','sha256':'a'*64,'inode':17}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','expected_image':self.source,
                      'client':self.client,'cli_sha256':'a'*64,'helper_sha256':'b'*64,'watcher':None}
        self.enterContext(patch(self.module+'guard_owner',return_value=self.owner))
        self.identity=self.enterContext(patch(self.module+'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.installed=self.enterContext(patch(self.module+'trusted_process_executable',return_value=self.executable))
        self.endpoint_probe=self.enterContext(patch(self.module+'linux_helper_lease_role',return_value=self.endpoint))
        self.candidates=self.enterContext(patch(self.module+'linux_source_loop_candidates',return_value=['/dev/loop73']))
        self.enterContext(patch('pathlib.Path.iterdir',side_effect=lambda:iter([Path('/proc')/str(self.helper['pid'])])))
        self.enterContext(patch('os.readlink',return_value='/usr/lib/lurker/bin/lurker-helper'))
        self.full=self.enterContext(patch(self.module+'observe_cli_loop_lease',side_effect=lambda request, **_:
                              {'loop':request['loop'],'lease':{'client':self.client,'helper':self.helper,'endpoint':self.endpoint}}))

    def test_discovered_descriptor_requires_the_complete_installed_source_and_control_peer_proof(self):
        self.assertEqual(observe_cli_source_lease(self.request)['loop'],'/dev/loop73')
        self.candidates.assert_called_once_with(self.helper,self.source)
        self.full.assert_called_once_with(self.request|{'loop':'/dev/loop73'}, allow_confirmed_reboot=False)
        self.endpoint_probe.assert_called_once_with(self.helper['pid'],1000)

    def test_loop_selector_malformed_digest_or_foreign_caller_is_rejected_before_discovery(self):
        for changed in ({'loop':'/dev/loop7'},{'schema':True},{'cli_sha256':'wrong'},
                        {'helper_sha256':'wrong'},{'client':self.client|{'uids':[0]*4}},
                        {'client':self.client|{'start_ticks':999}}):
            with self.assertRaises(ValueError):observe_cli_source_lease(self.request|changed)
        self.candidates.assert_not_called();self.full.assert_not_called()

    def test_source_path_or_descriptor_candidate_alone_does_not_prove_ownership(self):
        self.full.side_effect=ValueError('backing source or connected peer differs')
        with self.assertRaises(ValueError):observe_cli_source_lease(self.request)
        self.assertEqual(self.full.call_count,1)

    def test_ambiguous_complete_loop_proofs_do_not_select_the_first_match(self):
        self.candidates.return_value=['/dev/loop73','/dev/loop74']
        with self.assertRaises(ValueError):observe_cli_source_lease(self.request)
        self.assertEqual(self.full.call_count,2)

    def test_foreign_helper_role_or_namespace_never_reaches_descriptor_discovery(self):
        for changed in ({'uids':[1000]*4},{'boot':'other'},{'namespaces':{'mnt':17}},{'state':'Z'}):
            self.processes[self.helper['pid']]=self.helper|changed
            with self.assertRaises(ValueError):observe_cli_source_lease(self.request)
        self.candidates.assert_not_called()

    def test_different_helper_birth_or_endpoint_in_complete_proof_refuses(self):
        for change in ({'helper':self.helper|{'start_ticks':999}},{'endpoint':{'path':'other'}}):
            self.full.side_effect=lambda request, **_:{'loop':request['loop'],'lease':
                                 {'client':self.client,'helper':self.helper,'endpoint':self.endpoint}|change}
            with self.assertRaises(ValueError):observe_cli_source_lease(self.request)

    def test_unavailable_native_metadata_is_not_an_absence_result(self):
        self.candidates.side_effect=PermissionError('source descriptor unavailable')
        with self.assertRaises(PermissionError):observe_cli_source_lease(self.request)
        self.full.assert_not_called()

    def test_changed_installed_cli_at_end_of_discovery_refuses(self):
        self.installed.side_effect=[self.executable,self.executable,self.executable|{'inode':18}]
        with self.assertRaises(ValueError):observe_cli_source_lease(self.request)


class FrozenCliSourceDiscoveryControls(unittest.TestCase):
    def test_bounded_stdlib_observer_rejects_unknown_input_and_contains_no_mutating_operation(self):
        source=administrator_cli_source_lease_source();compile(source,'<cli-source-discovery>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','LOOP_CONFIGURE','os.kill','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True)
        self.assertEqual((result.returncode,json.loads(result.stdout)['error']),(1,'native CLI source-lease discovery refused'))
        self.assertEqual(result.stderr,b'')
